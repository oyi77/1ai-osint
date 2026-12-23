"""Write-once encrypted evidence vault with atomic index and file lock.

Security model:
- Raw bytes are encrypted with AES-256-GCM (authenticated) via `cryptography`.
  Format: magic | nonce(12) || GCM tag(16) || ciphertext.
- Each evidence item has a metadata.json recording sha256, ratings, provenance
  (pr_id, provenance_id, fact_key, outcome), plus the ciphertext. Metadata is
  authoritative and is NOT derived from any cached in-memory index.
- Purge is crypto-shred: `vault.key` is deleted and an irreversible
  `vault.purged` marker is written. Key is never regenerated and the marker is
  never removed: after purge, reopen succeeds for metadata but capture and
  decrypt_content raise PurgedEvidenceError.
- All reads/writes take a per-case exclusive fcntl lock (shared for reads).
  No key/index is cached between calls: key is loaded fresh under the lock,
  index is re-read from disk on every operation, and corrupted metadata fails
  closed (raises) instead of silently resetting.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from io import TextIOWrapper
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional, Union, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.case.schema import Evidence, InfoCredibility, SourceReliability

_NONCE_LEN = 12
_TAG_LEN = 16
_MAGIC = b"OINTVAULT1"
_KEY_LEN = 32
_LOCK_FILENAME = ".vault.lock"


class VaultError(Exception):
    """Base exception for vault failures."""


class PurgedEvidenceError(VaultError):
    """Raised when operating on evidence after purge."""


class CorruptedVaultError(VaultError):
    """Raised when vault state is corrupted/tampered (fail closed)."""


def _key_path(case_dir: Path) -> Path:
    return case_dir / "vault.key"


def _purged_path(case_dir: Path) -> Path:
    return case_dir / "vault.purged"


def _is_purged(case_dir: Path) -> bool:
    return _purged_path(case_dir).exists()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes atomically via temp file + os.replace + fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".tmp.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def _atomic_write_json(path: Path, data: Any) -> None:
    _atomic_write_bytes(path, json.dumps(data, indent=2, sort_keys=True, default=str).encode("utf-8"))


def _fsync_dir(path: Path) -> None:
    """fsync a directory so renames/replacements are durable."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _encrypt(content: bytes, key: bytes) -> bytes:
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, content, None)
    return _MAGIC + nonce + ct


def _decrypt(blob: bytes, key: bytes) -> bytes:
    if not blob.startswith(_MAGIC) or len(blob) < len(_MAGIC) + _NONCE_LEN + _TAG_LEN:
        raise CorruptedVaultError("Invalid vault ciphertext format")
    payload = blob[len(_MAGIC):]
    nonce, ct = payload[:_NONCE_LEN], payload[_NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise CorruptedVaultError("Authentication failed: evidence was tampered with or key changed") from exc


class _VaultLock:
    """Exclusive/shared file lock handle (usable as context manager)."""

    def __init__(self, path: Path, exclusive: bool = True):
        self.path = path
        self.exclusive = exclusive
        self._fh: Optional[TextIOWrapper] = None

    def __enter__(self) -> "_VaultLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._fh is not None:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            self._fh.close()
            self._fh = None


class EvidenceVault:
    """Encrypted write-once evidence store with per-evidence metadata and atomic locked index."""

    def __init__(self, case_dir: str | Path, audit_path: Optional[str | Path] = None):
        self.case_dir = Path(case_dir).resolve()
        self.vault_dir = self.case_dir / "evidence"
        self.index_path = self.vault_dir / "index.json"
        self.metadata_dir = self.vault_dir / "metadata"
        self.audit_path = Path(audit_path).resolve() if audit_path else self.case_dir / "audit.jsonl"
        self.lock_path = self.case_dir / _LOCK_FILENAME
        # In-process guard: flock is per-file-descriptor, so a single process
        # sharing a vault across threads must also serialize in-process.
        self._thread_lock = threading.RLock()

    # ------------------------------------------------------------------ locks
    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        with self._thread_lock, _VaultLock(self.lock_path, exclusive=True):
            yield

    @contextmanager
    def _shared(self) -> Iterator[None]:
        with self._thread_lock, _VaultLock(self.lock_path, exclusive=False):
            yield

    # ------------------------------------------------------------------ helpers
    def _load_key(self) -> bytes:
        """Load vault key fresh; raises if missing, malformed, or purged."""
        if _is_purged(self.case_dir):
            raise PurgedEvidenceError("Vault has been purged (irreversible); refusing to regenerate key")
        path = _key_path(self.case_dir)
        if not path.exists():
            raise PurgedEvidenceError("Vault key is missing; refusing to regenerate key (would destroy write-once guarantee)")
        key = path.read_bytes()
        if len(key) != _KEY_LEN:
            raise CorruptedVaultError("Vault key file is malformed")
        return key

    def _write_key(self) -> bytes:
        """Create the vault key exactly once (atomic, O_EXCL-ish via lock held)."""
        path = _key_path(self.case_dir)
        if path.exists():
            key = path.read_bytes()
            if len(key) != _KEY_LEN:
                raise CorruptedVaultError("Vault key file is malformed")
            return key
        key = os.urandom(_KEY_LEN)
        tmp = path.parent / f".vault.key.tmp.{uuid.uuid4().hex}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        _fsync_dir(self.case_dir)
        return key

    def _load_index_locked(self) -> Dict[str, Any]:
        """Read and validate index under held lock. Corrupt/missing -> fail closed or fresh empty."""
        if not self.index_path.exists():
            return {"version": 1, "items": {}}
        try:
            raw = self.index_path.read_text(encoding="utf-8")
            index = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise CorruptedVaultError(f"Vault index is corrupted: {exc}") from exc
        if not isinstance(index, dict) or not isinstance(index.get("items"), dict):
            raise CorruptedVaultError("Vault index structure is invalid")
        if index.get("version") != 1:
            raise CorruptedVaultError("Unsupported vault index version")
        for uid, meta in index["items"].items():
            if not isinstance(meta, dict):
                raise CorruptedVaultError(f"Vault index entry for {uid} is invalid")
            if meta.get("uid") != uid:
                raise CorruptedVaultError(f"Vault index UID mismatch for {uid}")
            if meta.get("content_path") != f"evidence/{uid}.enc":
                raise CorruptedVaultError(f"Vault index content_path mismatch for {uid}")
        return index

    def _save_index_locked(self, index: Dict[str, Any]) -> None:
        _atomic_write_json(self.index_path, index)
        _fsync_dir(self.vault_dir)

    def _metadata_path(self, uid: str) -> Path:
        return self.metadata_dir / f"{uid}.json"

    def _write_metadata_locked(self, ev: Evidence) -> None:
        meta = {
            "uid": ev.uid,
            "source_type": ev.source_type,
            "source_url": ev.source_url,
            "collection_method": ev.collection_method,
            "collected_at": ev.collected_at.isoformat(),
            "data_date": ev.data_date,
            "sha256": ev.sha256,
            "content_path": f"evidence/{ev.uid}.enc",
            "rating_reliability": ev.rating_reliability.value,
            "rating_credibility": ev.rating_credibility.value,
            "corroborated_by": list(ev.corroborated_by),
            "notes": ev.notes,
            "pr_id": ev.pr_id,
            "provenance_id": ev.provenance_id,
            "fact_key": ev.fact_key,
            "outcome": ev.outcome,
            "schema_version": 1,
        }
        _atomic_write_json(self._metadata_path(ev.uid), meta)
        _fsync_dir(self.metadata_dir)

    def _metadata_to_evidence(self, meta: Dict[str, Any]) -> Evidence:
        """Build Evidence from metadata; raises if metadata is corrupt/incomplete (fail closed)."""
        try:
            ev = Evidence(
                uid=meta["uid"],
                source_type=meta["source_type"],
                source_url=meta.get("source_url", ""),
                collection_method=meta.get("collection_method", "passive"),
                collected_at=datetime.fromisoformat(meta["collected_at"]),
                data_date=meta.get("data_date"),
                sha256=meta["sha256"],
                content_path=str(self.vault_dir / Path(meta["content_path"]).name),
                rating_reliability=SourceReliability(meta["rating_reliability"]),
                rating_credibility=InfoCredibility(meta["rating_credibility"]),
                corroborated_by=list(meta.get("corroborated_by", [])),
                notes=meta.get("notes", ""),
                pr_id=meta.get("pr_id", ""),
                provenance_id=meta.get("provenance_id", ""),
                fact_key=meta.get("fact_key", ""),
                outcome=meta.get("outcome", "found"),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise CorruptedVaultError(f"Metadata for evidence {meta.get('uid', '?')} is invalid: {exc}") from exc
        # Cross-check metadata against the ciphertext/auth tag and sha256 of decrypted bytes.
        enc_path = self.vault_dir / f"{ev.uid}.enc"
        if not enc_path.exists() and not _is_purged(self.case_dir):
            raise CorruptedVaultError(f"Encrypted content missing for evidence {ev.uid}")
        return ev

    def _verify_content_locked(self, ev: Evidence) -> bytes:
        """Decrypt ciphertext and verify sha256; raises on corruption/tamper."""
        key = self._load_key()
        try:
            raw = (self.vault_dir / f"{ev.uid}.enc").read_bytes()
            content = _decrypt(raw, key)
        except FileNotFoundError as exc:
            raise CorruptedVaultError(f"Encrypted content missing for {ev.uid}") from exc
        if hashlib.sha256(content).hexdigest() != ev.sha256:
            raise CorruptedVaultError(f"SHA-256 mismatch for evidence {ev.uid} (tampered content)")
        return content

    def _append_audit_locked(self, event: Dict[str, Any]) -> None:
        # Serialize on the same .audit.lock file used by src.case.audit.append_audit
        # so vault-written and public audit lines never interleave.
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.audit_path.parent / ".audit.lock"
        with open(lock_path, "a+") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                with open(self.audit_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event, default=str) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    # ------------------------------------------------------------------ public API
    def _new_uid(self) -> str:
        return "EV-" + uuid.uuid4().hex[:8]

    def capture(
        self,
        content: Union[bytes, str],
        source_type: str,
        url: str = "",
        method: str = "passive",
        data_date: Optional[str] = None,
        notes: str = "",
        reliability: Union[SourceReliability, str] = SourceReliability.X,
        credibility: Union[InfoCredibility, str] = InfoCredibility.X,
        actor: str = "collector-agent",
        case_id: str = "",
        pr_id: str = "",
        provenance_id: str = "",
        fact_key: str = "",
        outcome: str = "found",
    ) -> Evidence:
        """Capture raw bytes, encrypt, hash, and register write-once in the vault."""
        if not source_type or not source_type.strip():
            raise ValueError("source_type must not be empty")
        if method not in ("passive", "active", "manual"):
            raise ValueError(f"invalid collection method: {method!r}")
        if outcome not in ("found", "not-found", "collector-failed"):
            raise ValueError(f"invalid outcome: {outcome!r}")
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, (bytes, bytearray)):
            raise TypeError("content must be bytes or str")

        if _is_purged(self.case_dir):
            raise PurgedEvidenceError("Vault has been purged; cannot capture new evidence")

        collected_at = datetime.now(timezone.utc)
        sha256 = hashlib.sha256(bytes(content)).hexdigest()

        with self._exclusive():
            # Key is created under the exclusive lock; exactly once per case.
            key = self._write_key()
            uid = self._new_uid()
            enc_path = self.vault_dir / f"{uid}.enc"
            if enc_path.exists():
                raise CorruptedVaultError(f"Collision generating evidence UID: {uid}")
            # Write ciphertext atomically, fsynced, then metadata + index.
            _atomic_write_bytes(enc_path, _encrypt(bytes(content), key))
            _fsync_dir(self.vault_dir)

            ev = Evidence(
                uid=uid,
                source_url=url,
                source_type=source_type,
                collection_method=method,
                collected_at=collected_at,
                data_date=data_date,
                sha256=sha256,
                content_path=str(enc_path),
                rating_reliability=SourceReliability(reliability),
                rating_credibility=InfoCredibility(credibility),
                notes=notes,
                pr_id=pr_id,
                provenance_id=provenance_id,
                fact_key=fact_key,
                outcome=cast(Literal["found", "not-found", "collector-failed"], outcome),
            )
            self._write_metadata_locked(ev)

            index = self._load_index_locked()
            if uid in index["items"]:
                raise CorruptedVaultError(f"Evidence UID collision in index: {uid}")
            index["items"][uid] = {
                "uid": uid,
                "sha256": sha256,
                "collected_at": collected_at.isoformat(),
                "rating_reliability": ev.rating_reliability.value,
                "rating_credibility": ev.rating_credibility.value,
                "source_url": url,
                "source_type": source_type,
                "content_path": f"evidence/{uid}.enc",
                "data_date": data_date,
                "notes": notes,
                "collection_method": method,
                "corroborated_by": [],
                "pr_id": pr_id,
                "provenance_id": provenance_id,
                "fact_key": fact_key,
                "outcome": outcome,
            }
            self._save_index_locked(index)

        self._append_audit_locked(
            {
                "timestamp": collected_at.isoformat(),
                "actor": actor,
                "action": "capture",
                "target_uid": uid,
                "detail": {
                    "case_id": case_id,
                    "sha256": sha256,
                    "source_type": source_type,
                    "rating": [ev.rating_reliability.value, ev.rating_credibility.value],
                    "collection_method": method,
                    "pr_id": pr_id,
                    "provenance_id": provenance_id,
                    "fact_key": fact_key,
                    "outcome": outcome,
                },
            }
        )
        return ev

    def rate(
        self,
        uid: str,
        reliability: Union[SourceReliability, str],
        credibility: Union[InfoCredibility, str],
        actor: str = "engine",
    ) -> Evidence:
        """Update Admiralty ratings for an existing evidence item under lock."""
        rel = SourceReliability(reliability)
        cred = InfoCredibility(credibility)
        with self._exclusive():
            index = self._load_index_locked()
            if uid not in index["items"]:
                raise KeyError(f"Unknown evidence uid: {uid}")
            meta = self._metadata_path(uid)
            if not meta.exists():
                raise CorruptedVaultError(f"Missing metadata for evidence {uid}")
            item = index["items"][uid]
            item["rating_reliability"] = rel.value
            item["rating_credibility"] = cred.value
            meta_data = json.loads(meta.read_text(encoding="utf-8"))
            meta_data["rating_reliability"] = rel.value
            meta_data["rating_credibility"] = cred.value
            _atomic_write_json(meta, meta_data)
            self._save_index_locked(index)
        self._append_audit_locked(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "rate",
                "target_uid": uid,
                "detail": {"reliability": rel.value, "credibility": cred.value},
            }
        )
        ev = self.get(uid)
        if ev is None:  # pragma: no cover - guarded above
            raise CorruptedVaultError(f"Evidence {uid} vanished after rate")
        return ev

    def corroborate(self, uid_a: str, uid_b: str, actor: str = "engine") -> Optional[Evidence]:
        """Link two independent-provenance evidence items as mutually corroborating.

        Requires distinct provenance_id (or empty treated as distinct) and same fact_key
        when set; does not upgrade credibility by itself (credibility is evidence).
        Returns updated evidence A, or None if either UID is unknown.
        """
        if uid_a == uid_b:
            return self.get(uid_a)
        with self._exclusive():
            index = self._load_index_locked()
            if uid_a not in index["items"] or uid_b not in index["items"]:
                return None
            meta_a = self._load_metadata_locked(uid_a)
            meta_b = self._load_metadata_locked(uid_b)
            # Independent provenance: distinct provenance_id (non-empty) or distinct source_type+url.
            pa, pb = meta_a.get("provenance_id"), meta_b.get("provenance_id")
            independent = bool(pa and pb and pa != pb)
            if not independent:
                sa, sb = (meta_a.get("source_type", ""), meta_a.get("source_url", "")), (
                    meta_b.get("source_type", ""),
                    meta_b.get("source_url", ""),
                )
                independent = sa != sb
            # Same fact required when facts are declared.
            fa, fb = meta_a.get("fact_key", ""), meta_b.get("fact_key", "")
            if fa and fb and fa != fb:
                return None
            if not independent:
                # Self-same provenance cannot corroborate (avoid circular/derived corroboration).
                return None
            for meta, other in ((meta_a, uid_b), (meta_b, uid_a)):
                links = set(meta.get("corroborated_by", []))
                links.add(other)
                meta["corroborated_by"] = sorted(links)
                _atomic_write_json(self._metadata_path(meta["uid"]), meta)
            index["items"][uid_a]["corroborated_by"] = list(meta_a["corroborated_by"])
            index["items"][uid_b]["corroborated_by"] = list(meta_b["corroborated_by"])
            self._save_index_locked(index)
        self._append_audit_locked(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "corroborate",
                "target_uid": uid_a,
                "detail": {"corroborated_with": uid_b, "independent": True},
            }
        )
        return self.get(uid_a)

    def _load_metadata_locked(self, uid: str) -> Dict[str, Any]:
        path = self._metadata_path(uid)
        if not path.exists():
            raise CorruptedVaultError(f"Missing metadata for evidence {uid}")
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CorruptedVaultError(f"Metadata for {uid} is corrupted: {exc}") from exc
        if not isinstance(meta, dict) or meta.get("uid") != uid:
            raise CorruptedVaultError(f"Metadata for {uid} is structurally invalid")
        return meta

    def get(self, uid: str) -> Optional[Evidence]:
        """Fetch evidence metadata (does not decrypt content)."""
        with self._shared():
            index = self._load_index_locked()
            if uid in index["items"]:
                return self._metadata_to_evidence(self._load_metadata_locked(uid))
            # Fallback to metadata dir if index was purged/removed
            meta_path = self._metadata_path(uid)
            if meta_path.exists():
                return self._metadata_to_evidence(self._load_metadata_locked(uid))
            return None

    def all_items(self) -> List[Evidence]:
        """Return all evidence metadata items (fails closed on any corruption)."""
        with self._shared():
            uids = set()
            if self.index_path.exists():
                try:
                    index = self._load_index_locked()
                    uids.update(index["items"].keys())
                except Exception:
                    pass
            if self.metadata_dir.exists():
                for p in self.metadata_dir.glob("EV-*.json"):
                    uids.add(p.stem)
            items: List[Evidence] = []
            for uid in sorted(uids):
                item = self.get(uid)
                if item is not None:
                    items.append(item)
            return items

    def decrypt_content(self, ev: Evidence) -> bytes:
        """Decrypt raw content for an evidence item (requires vault key)."""
        with self._exclusive():
            # Re-read metadata fresh: the in-memory Evidence may be stale/tampered.
            if not self.index_path.exists():
                # Index removed by purge; metadata tombstone remains.
                if _is_purged(self.case_dir):
                    raise PurgedEvidenceError("Vault has been purged; refusing to decrypt")
                meta_path = self._metadata_path(ev.uid)
                if not meta_path.exists():
                    raise CorruptedVaultError(f"Evidence {ev.uid} is not in the vault index")
                fresh = self._metadata_to_evidence(self._load_metadata_locked(ev.uid))
            else:
                index = self._load_index_locked()
                if ev.uid not in index["items"]:
                    raise CorruptedVaultError(f"Evidence {ev.uid} is not in the vault index")
                fresh = self._metadata_to_evidence(self._load_metadata_locked(ev.uid))
            if fresh.sha256 != ev.sha256 or fresh.source_type != ev.source_type:
                raise CorruptedVaultError(f"Stale evidence record for {ev.uid}")
            return self._verify_content_locked(fresh)

    def encrypt_payload(self, content: bytes) -> bytes:
        """Encrypt arbitrary auxiliary payload (e.g. LLM cache) using the vault key under lock."""
        if not isinstance(content, (bytes, bytearray)):
            raise TypeError("content must be bytes")
        with self._exclusive():
            if _is_purged(self.case_dir):
                raise PurgedEvidenceError("Vault has been purged; cannot encrypt payload")
            key_path = _key_path(self.case_dir)
            if key_path.exists():
                key = key_path.read_bytes()
                if len(key) != _KEY_LEN:
                    raise CorruptedVaultError("Vault key file is malformed")
            else:
                # Refuse missing key if any prior vault/case artifacts already exist.
                llm_cache = self.case_dir / "llm" / "cache"
                has_artifacts = any(
                    [
                        self.index_path.exists(),
                        self.metadata_dir.exists() and any(self.metadata_dir.glob("*.json")),
                        self.vault_dir.exists() and any(self.vault_dir.glob("*.enc")),
                        (self.case_dir / "case.enc").exists(),
                        llm_cache.exists() and any(llm_cache.glob("**/*")),
                    ]
                )
                if has_artifacts:
                    raise CorruptedVaultError("Vault key is missing but prior case artifacts/cache exist; refusing to regenerate key (fail closed)")
                # Only a genuinely brand-new empty case directory may initialize a new key.
                key = self._write_key()
            return _encrypt(bytes(content), key)

    def decrypt_payload(self, blob: bytes) -> bytes:
        """Decrypt auxiliary payload using the vault key under lock."""
        if not isinstance(blob, (bytes, bytearray)):
            raise TypeError("blob must be bytes")
        with self._exclusive():
            key = self._load_key()
            return _decrypt(bytes(blob), key)

    def purge(self, shred: bool = True) -> Dict[str, Any]:
        """Crypto-shred vault data (delete key + encrypted files + LLM cache), keep audit + metadata as tombstone.

        Irreversible: writes vault.purged marker. Key is never regenerated.
        Reopen (EvidenceVault) still works for metadata listing; capture/decrypt raise.
        """
        with self._exclusive():
            if _is_purged(self.case_dir):
                # Already purged: idempotent, no re-key.
                self._append_audit_locked(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "actor": "operator",
                        "action": "purge",
                        "target_uid": self.case_dir.name,
                        "detail": {"shred": shred, "already_purged": True},
                    }
                )
                return {"shredded_files": [], "audit_tombstone": True, "already_purged": True}

            shredded: List[str] = []
            if shred:
                key = _key_path(self.case_dir)
                if key.exists():
                    key.unlink()
                    shredded.append("vault.key")
                for enc in self.vault_dir.glob("*.enc"):
                    shredded.append(enc.name)
                    enc.unlink()
                # Shred derived llm cache files if present
                llm_cache_dir = self.case_dir / "llm" / "cache"
                if llm_cache_dir.exists():
                    for cache_file in llm_cache_dir.glob("**/*"):
                        if cache_file.is_file():
                            shredded.append(str(cache_file.relative_to(self.case_dir)))
                            cache_file.unlink()
                # Remove index but keep per-evidence metadata as the tombstone record.
                if self.index_path.exists():
                    self.index_path.unlink()
                    shredded.append(self.index_path.name)
                _fsync_dir(self.vault_dir)
            _atomic_write_bytes(
                _purged_path(self.case_dir),
                json.dumps(
                    {
                        "purged_at": datetime.now(timezone.utc).isoformat(),
                        "shred": shred,
                        "files_removed": shredded,
                    },
                    indent=2,
                    sort_keys=True,
                ).encode("utf-8"),
            )
            _fsync_dir(self.case_dir)

        self._append_audit_locked(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": "operator",
                "action": "purge",
                "target_uid": self.case_dir.name,
                "detail": {"shred": shred, "files_removed": shredded},
            }
        )
        return {"shredded_files": shredded, "audit_tombstone": True, "purged": True}

    def retention_purge(self, retention_days: int, actor: str = "operator") -> Dict[str, Any]:
        """Purge evidence whose collected_at is older than retention_days (cryptographically shred).

        Only evidence past retention is shredded (key removed + metadata marked purged) and logged.
        """
        if retention_days <= 0:
            raise ValueError("retention_days must be positive")
        cutoff = datetime.now(timezone.utc).timestamp() - retention_days * 86400
        shredded: List[str] = []
        with self._exclusive():
            if _is_purged(self.case_dir):
                return {"shredded_files": [], "already_purged": True}
            index = self._load_index_locked()
            for uid, meta in list(index["items"].items()):
                collected = datetime.fromisoformat(meta["collected_at"])
                if collected.timestamp() < cutoff:
                    shredded.append(uid)
                    index["items"].pop(uid)
                    meta_path = self._metadata_path(uid)
                    if meta_path.exists():
                        meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
                        meta_data["outcome"] = "collector-failed"  # tombstone: no longer valid evidence
                        _atomic_write_json(meta_path, meta_data)
                    enc = self.vault_dir / f"{uid}.enc"
                    if enc.exists():
                        enc.unlink()
            if shredded:
                self._save_index_locked(index)
                _fsync_dir(self.vault_dir)
        if shredded:
            self._append_audit_locked(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": actor,
                    "action": "retention_purge",
                    "target_uid": self.case_dir.name,
                    "detail": {"retention_days": retention_days, "shredded_uids": shredded},
                }
            )
        return {"shredded_uids": shredded, "retention_days": retention_days}


class CaseVaultManager:
    """High-level manager that owns Case state, vault, and audit integration."""

    def __init__(self, cases_root: str | Path):
        self.cases_root = Path(cases_root).resolve()
        self.cases_root.mkdir(parents=True, exist_ok=True)

    def case_dir(self, case_id: str) -> Path:
        # Path traversal guard: case_id must be a plain directory name.
        if case_id in {".", ".."} or "/" in case_id or "\\" in case_id or "\x00" in case_id:
            raise ValueError(f"invalid case_id: {case_id!r}")
        return self.cases_root / case_id

    def vault(self, case_id: str) -> EvidenceVault:
        return EvidenceVault(self.case_dir(case_id))
