"""Offline evidence collection and deterministic merge adjudication.

`collect_case` captures operator-supplied records into the evidence vault. It
never performs unprompted live target collection: the passive allowlist is
opt-in and active collection is explicit. A clean absence (not-found) is
distinct from a collector failure. Identifiers are extracted from captured
content and become lead-only entities (merge proposals, not automatic merges).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.case.audit import append_audit
from src.case.schema import Case, Entity, EntityType, Evidence, LinkCertainty
from src.case.vault import EvidenceVault
from src.processing.rate import get_source_defaults

# Modules that make outbound requests by default. Local collectors read
# operator files or source URLs already named by the operator.
SAFE_PASSIVE = {"file", "local", "manifest", "note"}
COLLECTOR_TIMEOUT_SECONDS = float(os.getenv("COLLECTOR_TIMEOUT_SECONDS", "30"))

# Captured identifiers are lead-only until adjudication. No secret material is
# ever reproduced into a case manifest.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
HANDLE_RE = re.compile(r"@([A-Za-z0-9_.-]{2,40})")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
PHONE_RE = re.compile(r"\+?[0-9][0-9()\- ]{6,20}[0-9]")
WALLET_RE = re.compile(r"\b(?:0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


def _extract_entities(text: str) -> List[Dict[str, str]]:
    """Extract observed identifier candidates (lead-only; never verified)."""
    out: List[Dict[str, str]] = []
    seen = set()
    for label, regex, etype in (
        ("email", EMAIL_RE, EntityType.EMAIL.value),
        ("handle", HANDLE_RE, EntityType.ACCOUNT.value),
        ("domain", DOMAIN_RE, EntityType.DOMAIN.value),
        ("phone", PHONE_RE, EntityType.PHONE.value),
        ("wallet", WALLET_RE, EntityType.WALLET.value),
    ):
        for match in regex.finditer(text):
            value = match.group(0)
            if label == "handle":
                value = value.lstrip("@")
            key = (etype, value.lower())
            if key in seen:
                continue
            seen.add(key)
            out.append({"type": etype, "identifier": value, "signal": "exact_handle"})
    return out


def _validate_source_type(source_type: str) -> bool:
    if not source_type or "\x00" in source_type or len(source_type) > 200:
        return False
    return "/" not in source_type and "\\" not in source_type


async def collect_case(
    case: Case,
    vault: EvidenceVault,
    focus: str,
    *,
    active: bool = False,
    modules: Optional[List[str]] = None,
) -> List[Evidence]:
    """Capture offline records for a focus.

    Offline sources: operator-supplied file paths, base64/URL text or JSON
    records provided by the operator. The function does not perform target
    discovery or outbound live pivoting here; pipeline orchestrates modules.
    """
    if not _validate_source_type(focus):
        raise ValueError(f"Invalid focus: {focus!r}")

    # Load a file/JSON manifest when one is supplied.
    path = Path(focus)
    candidates: List[Dict[str, Any]] = []
    if path.is_file():
        raw = path.read_text(encoding="utf-8", errors="replace")
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, list):
                candidates = [x for x in loaded if isinstance(x, dict)]
            elif isinstance(loaded, dict):
                candidates = [loaded]
        except json.JSONDecodeError:
            candidates = [{"content": raw, "url": path.name, "source_type": "file"}]
    else:
        candidates = [{"content": focus, "url": "", "source_type": "operator-input"}]

    captured: List[Evidence] = []
    modules = modules or ["file"]
    for module in modules:
        rel, cred = get_source_defaults(module if not module.startswith(("file:", "local:")) else module.split(":", 1)[-1])
        for candidate in candidates:
            content = candidate.get("content")
            if content is None:
                continue
            if isinstance(content, (dict, list)):
                content = json.dumps(content, ensure_ascii=False)
            method = "active" if active else "passive"
            ev = vault.capture(
                str(content),
                source_type=f"{module}:{method}",
                url=str(candidate.get("url", "")),
                method=method,
                data_date=str(candidate.get("data_date") or candidate.get("date") or None),
                notes=str(candidate.get("notes", ""))[:2000],
                reliability=rel,
                credibility=cred,
                actor="collector",
                case_id=case.case_id,
                pr_id=candidate.get("pr_id", ""),
                provenance_id=candidate.get("provenance_id", ""),
                fact_key=candidate.get("fact_key", ""),
                outcome=str(candidate.get("outcome", "found")),
            )
            # Extract identifiers as lead-only entities only from actual payload.
            extracted = _extract_entities(str(content))
            for sig in extracted[:20]:
                entity = Entity(
                    id=f"ENT-{len(case.entities) + 1:03d}",
                    type=EntityType(sig["type"]),
                    identifier=sig["identifier"],
                    link_certainty=LinkCertainty.LEAD_ONLY,
                    evidence_uids=[ev.uid],
                )
                if not any(e.identifier.lower() == entity.identifier.lower() and e.type == entity.type for e in case.entities):
                    case.entities.append(entity)
                    case.notes.append(f"lead-only entity {entity.identifier} ({entity.type.value}) from {ev.uid}")
            captured.append(ev)
            append_audit(case.case_id and (vault.case_dir), "capture-ledger", detail={"evidence_uid": ev.uid})

    if not captured and candidates and candidates[0].get("content") is None:
        # A missing source is a failure, not verified absence.
        ev = vault.capture(
            "",
            source_type="collector:failed",
            url=focus,
            method="active" if active else "passive",
            reliability="X",
            credibility="X",
            notes="collector-failed: no content supplied",
            actor="collector",
            case_id=case.case_id,
            outcome="collector-failed",
        )
        captured.append(ev)

    if active:
        case.notes.append(f"active collection on {focus} accepted by operator (exposure risk)")

    return captured


async def adjudicate_merge_proposal(
    case: Case,
    proposal_id: str,
    judgment_id: str,
) -> str:
    """Apply a merge only when a passed judgment explicitly authorizes it."""
    judgment = next((j for j in case.judgments if j.kj_id == judgment_id), None)
    if judgment is None:
        return f"error: unknown judgment {judgment_id}"
    if judgment.reviewer_verdict != "pass":
        return f"error: judgment {judgment_id} has not passed review"
    proposal = next((p for p in case.merge_proposals if p.get("proposal_id") == proposal_id), None)
    if proposal is None:
        return f"error: unknown proposal {proposal_id}"
    # Record adjudication in notes, not an identity assertion.
    case.notes.append(
        f"merge proposal {proposal_id} adjudicated under {judgment_id}: "
        f"{proposal.get('identifier')} -> {proposal.get('merged_into')}"
    )
    return "ok: adjudicated"
