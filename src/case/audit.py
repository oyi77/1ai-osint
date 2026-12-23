"""Immutable append-only audit logging with atomic file locking (Sprint 1)."""

from __future__ import annotations

import fcntl
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from src.case.schema import AuditEvent


def append_audit(
    case_dir: str | Path,
    action: str,
    target_uid: Optional[str] = None,
    actor: str = "engine",
    detail: Optional[Dict[str, Any]] = None,
    model: Optional[str] = None,
    model_version: Optional[str] = None,
) -> AuditEvent:
    """Append immutable audit log event record to audit.jsonl with file locking."""
    case_path = Path(case_dir)
    case_path.mkdir(parents=True, exist_ok=True)
    audit_path = case_path / "audit.jsonl"
    lock_path = case_path / ".audit.lock"

    event = AuditEvent(
        timestamp=datetime.now(timezone.utc),
        actor=actor,
        action=action,
        target_uid=target_uid,
        detail=detail or {},
        model=model,
        model_version=model_version,
    )

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event.model_dump(mode="json"), default=str) + "\n")
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    return event
