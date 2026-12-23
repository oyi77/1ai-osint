"""Offline, operator-supplied intelligence case workflow for the separate `1ai` CLI."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import secrets
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Iterator, Optional

import typer

from src.analysis.judge import make_judgment, review_judgment
from src.case.audit import append_audit
from src.case.schema import AuditEvent, Case, ProductType, Requirement
from src.case.vault import EvidenceVault
from src.reports.qa.validate import Gate
from src.reports.render import render_case

app = typer.Typer(help="Offline ICD 203 case workflow; no target collection or discovery.", add_completion=False)
RULES_PATH = Path(__file__).resolve().parent / "reports" / "qa" / "gate_rules.yaml"

_CLEAN_ERRORS = (ValueError, FileNotFoundError, IsADirectoryError, NotADirectoryError, PermissionError, OSError)


class CleanExit(SystemExit):
    """Clean CLI error: message shown to user, no stack trace, proper exit code.

    SystemExit subclasses are caught by click/typer without printing a traceback,
    while str(exc) retains the human-readable message (for tests and CliRunner).
    """

    def __init__(self, message: str, code: int = 1):
        self.message = message
        self.code = code
        super().__init__(message)


def pipeline_command(*a, **k):
    """Register a command with clean error handling (no stack traces leaked to user)."""

    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except _CLEAN_ERRORS as exc:
                raise CleanExit(str(exc), 1) from None
            except typer.Exit:
                raise
        return app.command(*a, **k)(wrapped)
    return deco


def validate_case_id(value: str) -> str:
    if not value or value in {".", ".."} or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in value):
        raise ValueError(f"Invalid case ID: {value!r}")
    return value


def _case_dir(case_id: str) -> Path:
    path = Path(os.getenv("ONECASE_ROOT", "cases")) / validate_case_id(case_id)
    if path.is_symlink():
        raise ValueError("Case directory must not be a symlink")
    return path


def _output_dir(case_id: str) -> Path:
    root = Path(os.getenv("ONECASE_OUTPUTS", "outputs"))
    path = root / validate_case_id(case_id)
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Output directory must remain inside owned outputs root")
    return path


def _output_path(case_id: str, product: ProductType, out: Optional[Path]) -> Path:
    base = _output_dir(case_id)
    path = out or base / f"{case_id}-{product.value}.md"
    if path.suffix != ".md" or path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
        raise ValueError("Output must be a Markdown file inside this case's owned outputs directory")
    return path


@contextmanager
def _case_lock(case_dir: Path) -> Iterator[None]:
    if not case_dir.is_dir():
        raise ValueError(f"Case not found: {case_dir.name}")
    with (case_dir / ".case.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _atomic_write(path: Path, content: bytes) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as dest:
            dest.write(content)
            dest.flush()
            os.fsync(dest.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _audit(case_dir: Path, action: str, **kwargs) -> None:
    append_audit(case_dir, action, **kwargs)


def _audit_events(case_dir: Path) -> list[AuditEvent]:
    path = case_dir / "audit.jsonl"
    if not path.exists():
        return []
    return [AuditEvent.model_validate_json(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _save_case(case: Case, case_dir: Path, vault: EvidenceVault) -> None:
    _atomic_write(case_dir / "case.enc", vault.encrypt_payload(case.model_dump_json().encode("utf-8")))


def _purge_case(case_id: str, case_dir: Path, vault: EvidenceVault, reason: str) -> dict:
    targets = []
    for event in _audit_events(case_dir):
        if event.action == "export" and isinstance(event.detail.get("path"), str):
            try:
                targets.append(_output_path(case_id, ProductType(event.detail["product"]), Path(event.detail["path"])))
            except (ValueError, KeyError):
                continue
    targets.extend(_output_path(case_id, kind, None) for kind in ProductType)
    result = vault.purge(shred=True)
    (case_dir / "case.enc").unlink(missing_ok=True)
    for target in targets:
        target.unlink(missing_ok=True)
    _audit(case_dir, "purge", actor="operator" if reason == "operator" else "engine", detail={"reason": reason, "result": result})
    return result


def _load_case(case_id: str) -> tuple[Case, Path, EvidenceVault]:
    case_dir = _case_dir(case_id)
    if not case_dir.is_dir():
        raise ValueError(f"Case not found: {case_id}")
    if (case_dir / "vault.purged").exists():
        raise ValueError(f"Case {case_id} was purged")
    state = case_dir / "case.enc"
    if not state.is_file():
        raise ValueError(f"Sealed case state missing: {state}")
    vault = EvidenceVault(case_dir)
    case = Case.model_validate_json(vault.decrypt_payload(state.read_bytes()))
    if case.case_id != case_id:
        raise ValueError("Sealed state case ID does not match directory")
    if datetime.now(timezone.utc) >= case.created_at + timedelta(days=case.retention_days):
        _purge_case(case_id, case_dir, vault, "retention-expired")
        raise ValueError(f"Case {case_id} exceeded retention; data shredded")
    fresh = {ev.uid: ev for ev in vault.all_items()}
    if set(fresh) != {ev.uid for ev in case.evidence}:
        raise ValueError("Case evidence and vault index disagree")
    for ev in fresh.values():
        vault.decrypt_content(ev)
    case.evidence = list(fresh.values())
    case.audit = _audit_events(case_dir)
    return case, case_dir, vault


@pipeline_command("new-case")
def new_case(
    subject: str = typer.Option(..., "--subject", "-s"),
    pr: list[str] = typer.Option(..., "--pr", help="Priority requirement question (repeatable)."),
    category: list[str] = typer.Option([], "--category", help="Category per --pr, in order."),
    title: Optional[str] = typer.Option(None, "--title", "-t"),
    case_id: Optional[str] = typer.Option(None, "--id"),
    retention_days: int = typer.Option(730, "--retention-days"),
    opsec_policy: str = typer.Option("PALE_SHIELD", "--opsec-policy"),
) -> None:
    """Validate case requirements before creating encrypted, nonidentifying case directory."""
    if not pr:
        raise ValueError("Supply at least one --pr")
    if category and len(category) != len(pr):
        raise ValueError("Supply exactly one --category per --pr if categories given")
    cats = category if category else ["identity/username"] * len(pr)
    cid = validate_case_id(case_id or f"CASE-{secrets.token_hex(8)}")
    case = Case(
        case_id=cid, title=title or f"Intelligence assessment of {subject}", subject=subject,
        requirements=[Requirement(pr_id=f"PR-{i:02d}", question=question, category=cats[i - 1]) for i, question in enumerate(pr, 1)],
        retention_days=retention_days, opsec_policy=opsec_policy,
    )
    case_dir = _case_dir(cid)
    case_dir.mkdir(parents=True, exist_ok=False)
    with _case_lock(case_dir):
        vault = EvidenceVault(case_dir)
        _save_case(case, case_dir, vault)
        _audit(case_dir, "case-created", actor="operator", detail={"requirements": len(pr)})
    typer.echo(f"created {cid} ({len(pr)} requirement(s)) at {case_dir}")


@pipeline_command("collect")
def collect(
    case_id: str = typer.Argument(...),
    focus: str = typer.Option(..., "--focus", help="Existing PR id (e.g. PR-01)."),
    file: Optional[Path] = typer.Option(None, "--file", help="Operator-supplied local evidence file."),
    module: list[str] = typer.Option([], "--module", "-m", help="Collector module(s)."),
    outcome: str = typer.Option("found", "--outcome", help="found, not-found, or collector-failed."),
    claimed_source: Optional[str] = typer.Option(None, "--claimed-source", help="Unverified operator attribution."),
) -> None:
    """Capture local file bytes or offline module observation securely."""
    if outcome not in {"found", "not-found", "collector-failed"}:
        raise ValueError("--outcome must be found, not-found, or collector-failed")
    if file is None:
        raise ValueError("--file is required; no live or remote collection exists")
    if not file.is_file():
        raise ValueError(f"Local evidence file not found: {file}")
    content = file.read_bytes()
    with _case_lock(_case_dir(case_id)):
        case, case_dir, vault = _load_case(case_id)
        if focus not in {req.pr_id for req in case.requirements}:
            raise ValueError(f"Unknown priority requirement: {focus}")
        ev = vault.capture(
            content, source_type=f"manual:{module[0] if module else 'unverified'}", method="manual", actor="operator",
            case_id=case_id, pr_id=focus, outcome=outcome,
            notes=f"Offline capture; claimed source: {claimed_source or 'none'}"[:2000],
        )
        case.evidence.append(ev)
        _save_case(case, case_dir, vault)
        _audit(case_dir, "capture-ledger", target_uid=ev.uid, actor="operator", detail={"pr_id": focus, "outcome": outcome})
    typer.echo(f"captured {ev.uid} for {focus}: {outcome}")


@pipeline_command("resolve")
def resolve(case_id: str = typer.Argument(...)) -> None:
    """Reconcile local vault references and PR coverage; never discover or pivot targets."""
    with _case_lock(_case_dir(case_id)):
        case, case_dir, vault = _load_case(case_id)
        for req in case.requirements:
            relevant = [ev for ev in case.evidence if ev.pr_id == req.pr_id]
            if any(j.pr_id == req.pr_id and j.reviewer_verdict == "pass" for j in case.judgments):
                req.status = "answered"
            elif any(ev.outcome == "found" for ev in relevant):
                req.status = "partially_answered"
            elif relevant:
                req.status = "gap"
            else:
                req.status = "open"
        _save_case(case, case_dir, vault)
        _audit(case_dir, "resolve", detail={"coverage": case.coverage_report()})
    typer.echo(json.dumps(case.coverage_report(), sort_keys=True))


@pipeline_command("judge")
def judge(
    case_id: str = typer.Argument(...),
    pr: str = typer.Option(..., "--pr"),
    hypothesis: str = typer.Option(..., "--hypothesis"),
    evidence: list[str] = typer.Option([], "--evidence", "-e", help="Local evidence UID (repeatable)."),
) -> None:
    """Generate judgment through async Analysis API, limited to selected PR evidence."""
    with _case_lock(_case_dir(case_id)):
        case, case_dir, vault = _load_case(case_id)
        if pr not in {req.pr_id for req in case.requirements}:
            raise ValueError(f"Unknown priority requirement: {pr}")
        selected = evidence or [ev.uid for ev in case.evidence if ev.pr_id == pr and ev.outcome == "found"]
        if not selected:
            raise ValueError("Judgment requires found evidence belonging to specified PR")
        judgment = asyncio.run(make_judgment(case, pr, hypothesis, selected, case_dir=case_dir))
        case.judgments.append(judgment)
        _save_case(case, case_dir, vault)
        _audit(case_dir, "judge", detail={"kj_id": judgment.kj_id, "pr_id": pr})
    typer.echo(f"{judgment.kj_id}: {judgment.likelihood.value} | {judgment.confidence.value} (reviewer: {judgment.reviewer_verdict})")


@pipeline_command("review")
def review(case_id: str = typer.Argument(...)) -> None:
    """Adversarial review of each judgment through async Analysis API."""
    with _case_lock(_case_dir(case_id)):
        case, case_dir, vault = _load_case(case_id)
        if not case.judgments:
            raise ValueError("No judgments to review")
        for i, judgment in enumerate(case.judgments):
            case.judgments[i] = asyncio.run(review_judgment(case, judgment, case_dir=case_dir))
        _save_case(case, case_dir, vault)
        passed = sum(j.reviewer_verdict == "pass" for j in case.judgments)
        _audit(case_dir, "review", detail={"passed": passed, "total": len(case.judgments)})
    typer.echo(f"reviewed {len(case.judgments)} judgment(s): {passed} pass")
    if passed != len(case.judgments):
        raise typer.Exit(1)


@pipeline_command("render")
def render(
    case_id: str = typer.Argument(...),
    product: ProductType = typer.Option(ProductType.IA, "--product", "-p"),
    out: Optional[Path] = typer.Option(None, "--out", help="Markdown path inside owned outputs/<case>/ only."),
) -> None:
    """Publish owned output only after real renderer and QA Gate pass."""
    with _case_lock(_case_dir(case_id)):
        case, case_dir, vault = _load_case(case_id)
        target = _output_path(case_id, product, out)
        text = render_case(case, vault, product)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".md")
        temp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as dest:
                dest.write(text)
            findings = Gate(str(RULES_PATH), str(case_dir / "evidence")).run(temp)
            errors = [finding for finding in findings if finding["severity"] == "error"]
            _audit(case_dir, "qa-result", detail={"product": product.value, "result": "fail" if errors else "pass", "errors": len(errors)})
            if errors:
                for finding in errors:
                    typer.echo(f"{finding['rule']}: {finding['message']}", err=True)
                raise typer.Exit(1)
            os.replace(temp, target)
        finally:
            temp.unlink(missing_ok=True)
        _audit(case_dir, "export", detail={"product": product.value, "path": str(target)})
    typer.echo(f"published {target}")


@pipeline_command("purge")
def purge(case_id: str = typer.Argument(...), shred: bool = typer.Option(False, "--shred", help="Irreversibly delete key and owned case outputs.")) -> None:
    """Irreversibly crypto-shred case on explicit --shred only."""
    if not shred:
        raise ValueError("Purge requires explicit --shred")
    case_dir = _case_dir(case_id)
    if not case_dir.is_dir():
        raise ValueError(f"Case not found: {case_id}")
    with _case_lock(case_dir):
        vault = EvidenceVault(case_dir)
        result = _purge_case(case_id, case_dir, vault, "operator")
    typer.echo(f"purged {case_id}: {result}")
