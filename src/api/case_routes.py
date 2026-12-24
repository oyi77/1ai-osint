"""Case Workspace API router and endpoints for the React dashboard.

Exposes endpoints for case creation, evidence vault inspection, ACH judgment matrix management,
compliance reporting (GDPR/CCPA DSAR, erasure, Article 22 safeguards), and case purging.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from src.case.schema import Case, Requirement
from src.case.vault import EvidenceVault
from src.core.compliance_audit import ComplianceReportGenerator

router = APIRouter(prefix="/api/cases", tags=["Case Workspace"])

ONECASE_ROOT = Path(os.getenv("ONECASE_ROOT", "cases"))


class CreateCaseRequest(BaseModel):
    subject: str = Field(..., description="Target subject of intelligence assessment")
    title: Optional[str] = Field(default=None, description="Optional case title")
    requirements: List[str] = Field(..., description="Priority requirement questions")
    categories: Optional[List[str]] = Field(default=None, description="Optional category per PR")
    retention_days: int = Field(default=730)
    opsec_policy: str = Field(default="PALE_SHIELD")


class CollectEvidenceRequest(BaseModel):
    focus: str = Field(..., description="PR ID (e.g. PR-01)")
    content: str = Field(..., description="Evidence content or file path content")
    source_type: str = Field(default="manual")
    outcome: str = Field(default="found", pattern="^(found|not-found|collector-failed)$")
    claimed_source: Optional[str] = Field(default=None)


class JudgeRequest(BaseModel):
    pr_id: str
    hypothesis: str
    evidence_uids: List[str]
    likelihood: str
    confidence: str
    reasoning: str
    what_would_change_it: str


@router.get("")
def list_cases() -> List[Dict[str, Any]]:
    """List all available cases in ONECASE_ROOT."""
    if not ONECASE_ROOT.is_dir():
        return []
    out = []
    for path in ONECASE_ROOT.iterdir():
        if path.is_dir() and (path / "case.enc").is_file():
            try:
                vault = EvidenceVault(path)
                case_bytes = vault.decrypt_payload((path / "case.enc").read_bytes())
                case = Case.model_validate_json(case_bytes)
                out.append({
                    "case_id": case.case_id,
                    "title": case.title,
                    "subject": case.subject,
                    "created_at": case.created_at.isoformat(),
                    "requirements_count": len(case.requirements),
                    "evidence_count": len(case.evidence),
                    "judgments_count": len(case.judgments),
                })
            except Exception:
                pass
    return out


@router.post("")
def create_case(req: CreateCaseRequest) -> Dict[str, Any]:
    """Create a new encrypted case with priority requirements."""
    import secrets
    cid = f"CASE-{secrets.token_hex(8)}"
    case_dir = ONECASE_ROOT / cid
    if case_dir.exists():
        raise HTTPException(status_code=400, detail="Case already exists")
    case_dir.mkdir(parents=True, exist_ok=False)

    cats = req.categories if req.categories and len(req.categories) == len(req.requirements) else ["identity/username"] * len(req.requirements)
    case = Case(
        case_id=cid,
        title=req.title or f"Intelligence assessment of {req.subject}",
        subject=req.subject,
        requirements=[Requirement(pr_id=f"PR-{i:02d}", question=q, category=cats[i-1]) for i, q in enumerate(req.requirements, 1)],
        retention_days=req.retention_days,
        opsec_policy=req.opsec_policy,
    )
    vault = EvidenceVault(case_dir)
    encrypted = vault.encrypt_payload(case.model_dump_json().encode("utf-8"))
    (case_dir / "case.enc").write_bytes(encrypted)
    return {"success": True, "case_id": cid, "case_dir": str(case_dir)}


@router.get("/{case_id}")
def get_case(case_id: str) -> Dict[str, Any]:
    """Get full case details, requirements, and evidence metadata."""
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir() or not (case_dir / "case.enc").is_file():
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        vault = EvidenceVault(case_dir)
        case = Case.model_validate_json(vault.decrypt_payload((case_dir / "case.enc").read_bytes()))
        return case.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/{case_id}/evidence")
def capture_evidence(case_id: str, req: CollectEvidenceRequest) -> Dict[str, Any]:
    """Capture new evidence item into the case vault."""
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir() or not (case_dir / "case.enc").is_file():
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        vault = EvidenceVault(case_dir)
        case = Case.model_validate_json(vault.decrypt_payload((case_dir / "case.enc").read_bytes()))
        ev = vault.capture(
            req.content.encode("utf-8"),
            source_type=req.source_type,
            outcome=req.outcome,
            case_id=case_id,
            pr_id=req.focus,
            notes=f"Claimed source: {req.claimed_source or 'none'}",
        )
        case.evidence.append(ev)
        (case_dir / "case.enc").write_bytes(vault.encrypt_payload(case.model_dump_json().encode("utf-8")))
        return {"success": True, "uid": ev.uid, "sha256": ev.sha256}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/{case_id}/compliance/dsar")
def get_compliance_dsar(case_id: str) -> Dict[str, Any]:
    """Generate GDPR Article 15 DSAR and CCPA disclosure report."""
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir():
        raise HTTPException(status_code=404, detail="Case not found")
    gen = ComplianceReportGenerator(case_dir)
    return gen.generate_dsar_report()


@router.get("/{case_id}/compliance/erasure")
def get_compliance_erasure(case_id: str) -> Dict[str, Any]:
    """Verify GDPR Article 17 erasure and crypto-shred status."""
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir():
        raise HTTPException(status_code=404, detail="Case not found")
    gen = ComplianceReportGenerator(case_dir)
    return gen.verify_erasure_compliance()


@router.get("/{case_id}/compliance/art22")
def get_compliance_art22(case_id: str) -> Dict[str, Any]:
    """Verify GDPR Article 22 automated decision-making safeguards."""
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir():
        raise HTTPException(status_code=404, detail="Case not found")
    gen = ComplianceReportGenerator(case_dir)
    return gen.verify_automated_decision_safeguards()


@router.delete("/{case_id}")
def purge_case(case_id: str, shred: bool = Query(False)) -> Dict[str, Any]:
    """Crypto-shred case vault and audit tombstone."""
    if not shred:
        raise HTTPException(status_code=400, detail="Purge requires shred=true parameter")
    case_dir = ONECASE_ROOT / case_id
    if not case_dir.is_dir():
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        vault = EvidenceVault(case_dir)
        result = vault.purge(shred=True)
        (case_dir / "case.enc").unlink(missing_ok=True)
        return {"success": True, "purged": result}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
