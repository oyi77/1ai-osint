"""Unit tests for engine foundation (schema, vault, rate defaults, concurrency, purge, audit)."""

from __future__ import annotations

import multiprocessing
import tempfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from src.case.audit import append_audit
from src.case.schema import (
    Case,
    InfoCredibility,
    Judgment,
    Requirement,
    SourceReliability,
)
from src.case.vault import (
    CorruptedVaultError,
    EvidenceVault,
    PurgedEvidenceError,
)
from src.processing.rate import get_source_defaults


def test_source_defaults_exact_match():
    # Exact matches
    assert get_source_defaults("whois") == (SourceReliability.A, InfoCredibility.ONE)
    assert get_source_defaults("hibp") == (SourceReliability.A, InfoCredibility.TWO)
    assert get_source_defaults("username-checker:sherlock") == (SourceReliability.B, InfoCredibility.THREE)

    # No prefix inheritance per contract requirement
    assert get_source_defaults("username-checker:custom") == (SourceReliability.X, InfoCredibility.X)
    assert get_source_defaults("whois:extra") == (SourceReliability.X, InfoCredibility.X)
    assert get_source_defaults("unknown_source") == (SourceReliability.X, InfoCredibility.X)


def test_schema_validation():
    # Valid Requirement
    req = Requirement(pr_id="PR-01", question="Is subject active?", category="identity/username")
    assert req.pr_id == "PR-01"

    # Invalid Requirement status
    with pytest.raises(ValidationError):
        Requirement(pr_id="PR-01", question="test", status="invalid_status")

    # Valid Case ID path traversal check
    with pytest.raises(ValidationError):
        Case(case_id="../../etc", title="Bad", subject="bad")

        # Valid Judgment ID
        with pytest.raises(ValidationError):
            Judgment(
                kj_id="KJ-BADID",
                hypothesis="H1",
                likelihood="likely",
                confidence="HIGH CONFIDENCE",
                reasoning="valid reasoning",
                what_would_change_it="test",
            )


def test_vault_capture_and_decrypt():
    with tempfile.TemporaryDirectory() as tmpdir:
        vault = EvidenceVault(tmpdir)
        content = "sensitive intelligence payload"
        ev = vault.capture(
            content=content,
            source_type="whois",
            url="osint://whois/test",
            reliability=SourceReliability.A,
            credibility=InfoCredibility.ONE,
            pr_id="PR-01",
            provenance_id="prov-1",
            fact_key="domain:test.com",
            outcome="found",
        )

        assert ev.uid.startswith("EV-")
        assert ev.sha256 == hashlib_sha256(content.encode("utf-8"))
        assert ev.pr_id == "PR-01"

        decrypted = vault.decrypt_content(ev)
        assert decrypted == content.encode("utf-8")

        # Get and all_items
        fetched = vault.get(ev.uid)
        assert fetched is not None
        assert fetched.uid == ev.uid
        assert len(vault.all_items()) == 1


def test_vault_tamper_detection():
    with tempfile.TemporaryDirectory() as tmpdir:
        vault = EvidenceVault(tmpdir)
        ev = vault.capture(content="secret data", source_type="manual")

        # Tamper ciphertext file directly
        enc_path = Path(ev.content_path)
        bad_bytes = b"OINTVAULT1" + b"\x00" * 32
        enc_path.write_bytes(bad_bytes)

        with pytest.raises(CorruptedVaultError):
            vault.decrypt_content(ev)


def test_vault_purge_and_tombstone():
    with tempfile.TemporaryDirectory() as tmpdir:
        vault = EvidenceVault(tmpdir)
        ev = vault.capture(content="data to shred", source_type="manual")

        res = vault.purge(shred=True)
        assert res["purged"] is True
        assert "vault.key" in res["shredded_files"]

        # Reopening metadata works (tombstone)
        vault2 = EvidenceVault(tmpdir)
        items = vault2.all_items()
        assert len(items) == 1
        assert items[0].uid == ev.uid

        # Capture and decrypt must fail after purge (no key regeneration)
        with pytest.raises(PurgedEvidenceError):
            vault2.capture(content="new capture", source_type="manual")

        with pytest.raises(PurgedEvidenceError):
            vault2.decrypt_content(items[0])


def test_vault_corroborate():
    with tempfile.TemporaryDirectory() as tmpdir:
        vault = EvidenceVault(tmpdir)
        ev1 = vault.capture(
            content="fact A",
            source_type="whois",
            provenance_id="p1",
            fact_key="owner:alice",
        )
        ev2 = vault.capture(
            content="fact B",
            source_type="court_records",
            provenance_id="p2",
            fact_key="owner:alice",
        )

        # Different provenance, same fact_key -> succeeds
        updated = vault.corroborate(ev1.uid, ev2.uid)
        assert updated is not None
        assert ev2.uid in updated.corroborated_by

        # Same provenance or conflicting fact_key should not corroborate
        ev3 = vault.capture(
            content="fact C",
            source_type="whois",
            provenance_id="p1",
            fact_key="owner:bob",
        )
        assert vault.corroborate(ev1.uid, ev3.uid) is None


def test_audit_append():
    with tempfile.TemporaryDirectory() as tmpdir:
        event = append_audit(
            tmpdir,
            action="test_action",
            target_uid="EV-12345678",
            actor="unit-test",
            detail={"note": "hello"},
        )
        assert event.action == "test_action"
        audit_path = Path(tmpdir) / "audit.jsonl"
        assert audit_path.exists()
        lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1


def _mp_worker(tmpdir: str, i: int):
    vault = EvidenceVault(tmpdir)
    vault.capture(content=f"payload {i}", source_type="manual", pr_id=f"PR-{i:02d}")


def test_multi_process_concurrency():
    with tempfile.TemporaryDirectory() as tmpdir:
        processes = []
        for i in range(5):
            p = multiprocessing.Process(target=_mp_worker, args=(tmpdir, i))
            processes.append(p)
            p.start()
        for p in processes:
            p.join()

        vault = EvidenceVault(tmpdir)
        items = vault.all_items()
        assert len(items) == 5


def hashlib_sha256(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()
