"""Auditable async LLM wrapper: deterministic params, retry, encrypted cache, budget, audit."""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

import httpx

from src.case.audit import append_audit
from src.case.vault import EvidenceVault

DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "qwen2.5:7b"
TEMPERATURE = 0.0
SEED = 42

class LLMCallCapError(RuntimeError):
    """Per-case call budget exhausted."""
class LLMError(RuntimeError):
    """Provider or response unusable."""

def _env(name: str, default: str) -> str:
    return os.getenv(name, default)

def _cache_key(prompt: str, model: str, response_format: str) -> str:
    h = hashlib.sha256()
    for part in (_env("LLM_CACHE_VERSION", "1"), prompt, model, response_format):
        h.update(part.encode() + b"\0")
    return h.hexdigest()

@contextmanager
def _case_lock(case_dir: Path) -> Iterator[None]:
    d = case_dir / "llm"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / ".llm.lock", "a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

def _load_budget(case_dir: Path) -> dict:
    p = case_dir / "llm" / "budget.json"
    if p.exists():
        try:
            v = json.loads(p.read_text())
            if isinstance(v, dict):
                return v
        except (OSError, json.JSONDecodeError):
            pass
    return {"used": 0}

def _charge_attempt(case_dir: Path) -> None:
    with _case_lock(case_dir):
        budget = _load_budget(case_dir)
        used = int(budget.get("used", 0))
        cap = int(budget.get("max", _env("MAX_LLM_CALLS", "100")))
        if used >= cap:
            raise LLMCallCapError(f"MAX_LLM_CALLS ({cap}) reached for case {case_dir.name}; pipeline stopped explicitly")
        budget["used"] = used + 1
        p = case_dir / "llm" / "budget.json"
        tmp = p.with_name(f".budget.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(budget))
        os.replace(tmp, p)

def _endpoint() -> str:
    base = _env("LLM_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    if base.endswith("/v1"):
        root, chat = base[:-3], base + "/chat/completions"
    elif base.endswith("/api"):
        root, chat = base, base + "/chat"
    else:
        root, chat = base, base + "/v1/chat/completions"
    remote = not (root.startswith("http://localhost") or root.startswith("http://127.0.0.1"))
    if remote and _env("LLM_ALLOW_REMOTE", "0") != "1":
        raise LLMError("Remote LLM endpoint requires explicit LLM_ALLOW_REMOTE=1 opt-in")
    if remote and not root.startswith("https://"):
        raise LLMError("Remote LLM endpoints must use HTTPS")
    return chat

def _cache_read(case_dir: Path, key: str, vault: EvidenceVault) -> Optional[dict]:
    p = case_dir / "llm" / "cache" / f"{key}.enc"
    if not p.exists():
        return None
    try:
        return json.loads(vault.decrypt_payload(p.read_bytes()))
    except Exception:
        return None

def _cache_write(case_dir: Path, key: str, value: dict, vault: EvidenceVault) -> None:
    p = case_dir / "llm" / "cache" / f"{key}.enc"
    p.parent.mkdir(parents=True, exist_ok=True)
    blob = vault.encrypt_payload(json.dumps(value, separators=(",", ":")).encode())
    tmp = p.with_name(f".{key}.{os.getpid()}.tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, p)

def _content(data: dict) -> str:
    choices = data.get("choices") or []
    if choices:
        v = (choices[0].get("message") or {}).get("content")
        if isinstance(v, str):
            return v
        # Some providers return content as a list of parts.
        if isinstance(v, list):
            parts = [p.get("text", "") if isinstance(p, dict) else str(p) for p in v]
            joined = "".join(parts)
            if joined:
                return joined
    v = (data.get("message") or {}).get("content") or data.get("response")
    if isinstance(v, str):
        return v
    raise LLMError("LLM response missing content")


# HTTP status codes that are worth retrying (transient).
_RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 520, 521, 522, 524}


def _is_retryable(exc: Exception) -> bool:
    if isinstance(exc, (httpx.TransportError, httpx.TimeoutException)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in _RETRYABLE_STATUS
    if isinstance(exc, LLMError):
        msg = str(exc).lower()
        # Empty/missing content is retryable; invalid JSON structure is not.
        return "missing content" in msg or "empty" in msg
    return False

def _usage(data: dict) -> tuple[int, int]:
    u = data.get("usage") or {}
    return int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0)

async def call_llm(prompt: str, response_format: str = "json_object", *, case_id: str,
                   case_dir: Path, actor: str = "llm", model: Optional[str] = None,
                   system_prompt: Optional[str] = None,
                   transport: Optional[httpx.AsyncBaseTransport] = None) -> dict:
    case_dir = Path(case_dir)
    model = model or _env("LLM_MODEL", DEFAULT_MODEL)
    url = _endpoint()
    key = _cache_key(prompt, model, response_format)
    vault = EvidenceVault(case_dir)
    cached = _cache_read(case_dir, key, vault)
    if cached is not None:
        u = cached.get("usage") or {}
        append_audit(case_dir, "llm_cache_hit", actor=actor, model=model,
                     model_version=cached.get("model_version"), detail={"case_id": case_id,
                     "prompt_hash": key, "prompt_tokens": u.get("prompt_tokens", 0),
                     "completion_tokens": u.get("completion_tokens", 0), "attempt": 0})
        return cached["response"]
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})
    payload: dict[str, Any] = {"model": model, "messages": messages,
                              "temperature": TEMPERATURE, "seed": SEED}
    if response_format:
        payload["response_format"] = {"type": response_format}
    headers = {"Content-Type": "application/json"}
    api_key = _env("LLM_API_KEY", "")
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    attempts = int(_env("LLM_MAX_RETRIES", "3"))
    last = "no attempt"
    backoff_base = float(_env("LLM_BACKOFF_BASE", "0.5"))
    for attempt in range(1, attempts + 1):
        _charge_attempt(case_dir)
        retryable = True
        try:
            async with httpx.AsyncClient(timeout=float(_env("LLM_TIMEOUT", "60")), transport=transport) as client:
                r = await client.post(url, json=payload, headers=headers)
            if r.status_code == 429 or r.status_code >= 500:
                last = f"HTTP {r.status_code}"
                append_audit(case_dir, "llm_attempt_failed", actor=actor, model=model,
                             detail={"attempt": attempt, "prompt_hash": key, "error": last})
                # Only retry transient status codes.
                if r.status_code not in _RETRYABLE_STATUS:
                    retryable = False
            else:
                r.raise_for_status()
                try:
                    data = r.json()
                except ValueError as exc:
                    last = f"invalid JSON body: {exc}"
                    append_audit(case_dir, "llm_attempt_failed", actor=actor, model=model,
                                 detail={"attempt": attempt, "prompt_hash": key, "error": last})
                else:
                    version = str(data.get("model") or _env("LLM_MODEL_VERSION", "unknown"))
                    pt, ct = _usage(data)
                    # Handle empty response body gracefully (retry if retryable).
                    try:
                        content_str = _content(data)
                    except LLMError as exc:
                        content_str = ""
                        last = str(exc)
                        append_audit(case_dir, "llm_attempt_failed", actor=actor, model=model,
                                     model_version=version, detail={"attempt": attempt,
                                     "prompt_hash": key, "error": last})
                        # Empty/missing content is retryable.
                        if not _is_retryable(exc):
                            retryable = False
                    if content_str:
                        try:
                            parsed = json.loads(content_str)
                        except json.JSONDecodeError as exc:
                            last = f"invalid JSON content: {exc}"
                            append_audit(case_dir, "llm_failure", actor=actor, model=model,
                                         model_version=version, detail={"prompt_hash": key,
                                         "error": last, "prompt_tokens": pt,
                                         "completion_tokens": ct, "attempt": attempt})
                            raise LLMError(f"Invalid JSON response: {exc}") from exc
                        if response_format == "json_object" and not isinstance(parsed, dict):
                            raise LLMError("LLM response is not a JSON object")
                        append_audit(case_dir, "llm_attempt", actor=actor, model=model, model_version=version,
                                     detail={"prompt_hash": key, "prompt_tokens": pt,
                                     "completion_tokens": ct, "attempt": attempt})
                        _cache_write(case_dir, key, {"response": parsed, "usage": {"prompt_tokens": pt,
                                     "completion_tokens": ct}, "model_version": version}, vault)
                        return parsed
        except (httpx.TransportError, httpx.TimeoutException, httpx.HTTPStatusError, ValueError) as exc:
            last = str(exc)
            append_audit(case_dir, "llm_attempt_failed", actor=actor, model=model,
                         detail={"attempt": attempt, "prompt_hash": key, "error": last})
            retryable = _is_retryable(exc)
        if attempt < attempts and retryable:
            await asyncio.sleep(backoff_base * (2 ** (attempt - 1)))
        elif attempt < attempts and not retryable:
            # Non-retryable failure: stop immediately instead of wasting attempts.
            break
    append_audit(case_dir, "llm_failure", actor=actor, model=model,
                 detail={"prompt_hash": key, "attempts": attempts, "error": last})
    raise LLMError(f"LLM call failed after {attempts} attempts: {last}")
