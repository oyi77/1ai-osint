"""ICD 203 & Intelligence Cycle schema definitions (Sprint 1).

Single source of truth for all case dossiers, evidence vault items, entities,
requirements, judgments, audit events, and analytic standards.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class SourceReliability(str, Enum):
    """Admiralty Code - Source Reliability (A-F, X)."""
    A = "A"  # Completely reliable
    B = "B"  # Usually reliable
    C = "C"  # Fairly reliable
    D = "D"  # Not usually reliable
    E = "E"  # Unreliable
    F = "F"  # Cannot be judged / unrated
    X = "X"  # Unknown / unrated


class InfoCredibility(str, Enum):
    """Admiralty Code - Information Credibility (1-6, X)."""
    ONE = "1"     # Confirmed by other sources
    TWO = "2"     # Probably true
    THREE = "3"   # Possibly true
    FOUR = "4"    # Doubtful
    FIVE = "5"    # Improbable
    SIX = "6"     # Cannot be judged
    X = "X"       # Unknown / unrated


class Likelihood(str, Enum):
    """ICD 203 Standard Likelihood Terms (strictly 7 terms)."""
    REMOTE = "remote"
    HIGHLY_UNLIKELY = "highly unlikely"
    UNLIKELY = "unlikely"
    ROUGHLY_EVEN_CHANCE = "roughly even chance"
    LIKELY = "likely"
    VERY_LIKELY = "very likely"
    ALMOST_CERTAIN = "almost certain"


class Confidence(str, Enum):
    """ICD 203 Confidence Levels (determined deterministically via rubric)."""
    HIGH = "HIGH CONFIDENCE"
    MODERATE = "MODERATE CONFIDENCE"
    LOW = "LOW CONFIDENCE"


class EntityType(str, Enum):
    PERSON = "person"
    ACCOUNT = "account"
    EMAIL = "email"
    PHONE = "phone"
    DOMAIN = "domain"
    WALLET = "wallet"
    IMAGE = "image"
    ORG = "org"
    LOCATION = "location"
    DOCUMENT = "document"


class LinkCertainty(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    POSSIBLE = "possible"
    LEAD_ONLY = "lead-only"


class StatementKind(str, Enum):
    OBSERVED = "OBSERVED"
    INFERENCE = "INFERENCE"
    ASSUMPTION = "ASSUMPTION"


class ProductType(str, Enum):
    IA = "IA"    # Intelligence Assessment
    IB = "IB"    # Intelligence Bulletin
    IIR = "IIR"  # Intelligence Information Report (unevaluated raw intel)


class Evidence(BaseModel):
    """Captured raw intelligence or metadata item with Admiralty ratings."""
    uid: str = Field(..., description="Unique evidence ID (e.g. EV-xxxxxxxx)")
    source_url: str = Field(default="", description="Origin URL or query target")
    source_type: str = Field(..., description="Collector family & tool (e.g. 'username-checker:sherlock')")
    collection_method: str = Field(default="passive", description="passive, active, or manual")
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    data_date: Optional[str] = Field(default=None, description="When the underlying fact occurred")
    sha256: str = Field(..., description="SHA-256 hash of raw content")
    content_path: str = Field(..., description="Path to encrypted or stored raw bytes")
    rating_reliability: SourceReliability = Field(default=SourceReliability.X)
    rating_credibility: InfoCredibility = Field(default=InfoCredibility.X)
    corroborated_by: List[str] = Field(default_factory=list, description="List of corroborating evidence uids")
    notes: str = Field(default="")
    pr_id: str = Field(default="", description="Associated requirement ID")
    provenance_id: str = Field(default="", description="Unique provenance identifier for corroboration")
    fact_key: str = Field(default="", description="Normalized fact key for corroboration matching")
    outcome: Literal["found", "not-found", "collector-failed"] = Field(default="found", description="Collection outcome")

    @field_validator("uid")
    @classmethod
    def _valid_uid(cls, value: str) -> str:
        if not re.fullmatch(r"EV-[0-9a-f]{8}", value):
            raise ValueError("UID must be 'EV-' plus 8 hex chars")
        return value

    @field_validator("sha256")
    @classmethod
    def _valid_sha256(cls, value: str) -> str:
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("sha256 must be 64 lowercase hex chars")
        return value

    @field_validator("provenance_id", "fact_key", "pr_id")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()


class Entity(BaseModel):
    """Target entity or resolved attribute node in the intelligence graph."""
    id: str = Field(..., description="Unique entity ID")
    type: EntityType
    identifier: str = Field(..., description="Normalized username, email, IP, wallet, etc.")
    link_certainty: LinkCertainty = Field(default=LinkCertainty.LEAD_ONLY)
    evidence_uids: List[str] = Field(default_factory=list)
    merged_into: Optional[str] = Field(default=None, description="Target entity ID if merged")


class Statement(BaseModel):
    """Analytic statement with epistemological type (ICD 203)."""
    kind: StatementKind = Field(default=StatementKind.OBSERVED)
    text: str = Field(..., description="Statement text")
    evidence_uids: List[str] = Field(default_factory=list)
    judgment_id: Optional[str] = Field(default=None)
    impact_if_wrong: str = Field(default="", description="Epistemic impact if statement is incorrect")

    @field_validator("text")
    @classmethod
    def _nonempty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("statement text must not be blank")
        return value.strip()

    @field_validator("evidence_uids")
    @classmethod
    def _valid_uids(cls, value: List[str]) -> List[str]:
        for uid in value:
            if not re.fullmatch(r"EV-[0-9a-f]{8}", uid):
                raise ValueError(f"Invalid evidence UID in statement: {uid}")
        return value
class Requirement(BaseModel):
    """Essential Information Requirement (EIR) or Priority Requirement (PR)."""
    pr_id: str = Field(..., description="Requirement ID (e.g. PR-01)")
    question: str = Field(..., description="Intelligence question to answer")
    status: str = Field(default="open", description="open, partially_answered, answered, gap")
    category: str = Field(default="identity/username", description="Requirement category")

    @field_validator("pr_id", "question")
    @classmethod
    def _nonempty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value.strip()

    @field_validator("status")
    @classmethod
    def _known_status(cls, value: str) -> str:
        if value not in ("open", "partially_answered", "answered", "gap"):
            raise ValueError("invalid requirement status")
        return value


class Judgment(BaseModel):
    """Key analytic judgment evaluated via ACH and confidence rubric."""
    kj_id: str = Field(..., description="Judgment ID (e.g. KJ-01)")
    hypothesis: str = Field(..., description="Analytic hypothesis statement")
    evidence_uids: List[str] = Field(default_factory=list)
    likelihood: Likelihood
    confidence: Confidence
    reasoning: str = Field(..., description="Detailed analytic reasoning")
    what_would_change_it: str = Field(..., description="Observable indicator that would invert judgment")
    alternatives_rejections: List[Dict[str, Any]] = Field(default_factory=list, description="Alternatives considered & rejected")
    ach_matrix: Dict[str, Dict[str, str]] = Field(default_factory=dict, description="{ev_uid: {hypothesis_id: 'C'/'I'/'N'/'-'}}")
    sensitivity: List[str] = Field(default_factory=list, description="Weakest evidence dependencies")
    reviewer_verdict: str = Field(default="pending", description="'pass' or 'revise: <reason>'")
    pr_id: str = Field(default="", description="Associated requirement ID")
    hypothesis_id: str = Field(default="H1", description="Hypothesis identifier (e.g. H1, H2)")

    @field_validator("kj_id")
    @classmethod
    def _valid_kj_id(cls, value: str) -> str:
        if not value.startswith("KJ-") or len(value) != 6:
            raise ValueError("Judgment ID must be 'KJ-' plus 3 digits")
        return value

    @field_validator("reasoning", "what_would_change_it")
    @classmethod
    def _nonempty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value.strip()

    @field_validator("ach_matrix")
    @classmethod
    def _ach_cells(cls, value: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
        for ev_uid, cells in value.items():
            if not re.fullmatch(r"EV-[0-9a-f]{8}", ev_uid):
                raise ValueError(f"Invalid evidence UID in ACH matrix: {ev_uid}")
            for hid, cell in cells.items():
                if not hid.startswith("H") or not hid[1:].isdigit():
                    raise ValueError(f"Invalid hypothesis ID in ACH matrix: {hid}")
                if cell not in ("C", "I", "N", "-"):
                    raise ValueError(f"ACH cell must be C/I/N/-, got {cell!r}")
        return value


class AuditEvent(BaseModel):
    """Immutable audit log event record."""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    actor: str = Field(..., description="Agent ID or human user")
    action: str = Field(..., description="Action performed (capture, rate, merge, judge, etc.)")
    target_uid: Optional[str] = Field(default=None)
    detail: Dict[str, Any] = Field(default_factory=dict)
    model: Optional[str] = Field(default=None)
    model_version: Optional[str] = Field(default=None)

    @field_validator("actor", "action")
    @classmethod
    def _nonempty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value.strip()


class Case(BaseModel):
    """Master Case Dossier containing requirements, entities, evidence, and judgments."""
    case_id: str = Field(..., description="Unique case identifier")
    title: str = Field(..., description="Case title / subject description")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    subject: str = Field(..., description="Primary research subject")
    requirements: List[Requirement] = Field(default_factory=list)
    entities: List[Entity] = Field(default_factory=list)
    evidence: List[Evidence] = Field(default_factory=list)
    judgments: List[Judgment] = Field(default_factory=list)
    audit: List[AuditEvent] = Field(default_factory=list)
    opsec_policy: str = Field(default="PALE_SHIELD", description="Active OPSEC policy")
    retention_days: int = Field(default=730, description="Data retention period in days")
    notes: List[str] = Field(default_factory=list, description="Case notes")
    pivot_tasks: List[Dict[str, Any]] = Field(default_factory=list, description="Generated pivot tasks")
    merge_proposals: List[Dict[str, Any]] = Field(default_factory=list, description="Entity merge proposals")
    completed_pivots: List[str] = Field(default_factory=list, description="Completed pivot task IDs")
    user_agent: str = Field(default="1ai-osint/0.1", description="User agent for collectors")
    proxy: Optional[str] = Field(default=None, description="Proxy URL for collectors")
    statements: List[Statement] = Field(default_factory=list, description="Epistemic statements")

    @field_validator("case_id")
    @classmethod
    def _valid_case_id(cls, value: str) -> str:
        if not value or value in {".", ".."} or "/" in value or "\\" in value or "\x00" in value:
            raise ValueError("case_id must be a plain directory name (no path separators)")
        return value

    @field_validator("retention_days")
    @classmethod
    def _positive_days(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("retention_days must be positive")
        return value

    def evidence_by_uid(self, uid: str) -> Optional[Evidence]:
        """Lookup evidence item by UID."""
        for e in self.evidence:
            if e.uid == uid:
                return e
        return None

    def coverage_report(self) -> Dict[str, Any]:
        """Compute coverage status across all requirements (including per-PR category/status)."""
        status_counts = {"open": 0, "partially_answered": 0, "answered": 0, "gap": 0}
        for req in self.requirements:
            status_counts[req.status] = status_counts.get(req.status, 0) + 1

        # Per-PR aggregation preserving question and category, with evidence count.
        pr_map: Dict[str, Dict[str, Any]] = {}
        for req in self.requirements:
            pr_id = req.pr_id
            pr_entry = pr_map.setdefault(
                pr_id,
                {
                    "pr_id": pr_id,
                    "question": req.question,
                    "category": req.category,
                    "status": req.status,
                    "evidence_count": 0,
                    "evidence_uids": [],
                },
            )
            for ev in self.evidence:
                if ev.pr_id == pr_id:
                    pr_entry["evidence_count"] += 1
                    if ev.uid not in pr_entry["evidence_uids"]:
                        pr_entry["evidence_uids"].append(ev.uid)

        return {
            "total_requirements": len(self.requirements),
            "status_counts": status_counts,
            "pr_coverage": list(pr_map.values()),
        }
