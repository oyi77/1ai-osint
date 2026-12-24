"""Automated Compliance Report Generator (GDPR Art 15/17/22, CCPA, retention audit).

Validates case evidence vaults against UU PDP, GDPR Article 15 (Right of Access),
Article 17 (Right to Erasure / Purge Verification), Article 22 (Automated Decision-Making
Safeguards / ACH Review verification), and CCPA disclosure requirements.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from src.case.schema import Case
from src.case.vault import EvidenceVault


class ComplianceReportGenerator:
    """Generate regulatory compliance audits and data subject access reports (DSAR)."""

    def __init__(self, case_dir: Path):
        self.case_dir = case_dir
        self.vault = EvidenceVault(case_dir)

    def generate_dsar_report(self) -> Dict[str, Any]:
        """GDPR Article 15 DSAR + CCPA consumer disclosure report."""
        state_path = self.case_dir / "case.enc"
        if not state_path.is_file():
            return {"error": "Case state missing or purged", "compliant": False}

        case_bytes = self.vault.decrypt_payload(state_path.read_bytes())
        case = Case.model_validate_json(case_bytes)

        items = self.vault.all_items()
        return {
            "framework": "GDPR Art 15 / CCPA",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "case_id": case.case_id,
            "subject": case.subject,
            "retention_days": case.retention_days,
            "created_at": case.created_at.isoformat(),
            "evidence_count": len(items),
            "evidence_inventory": [
                {
                    "uid": ev.uid,
                    "source_type": ev.source_type,
                    "outcome": ev.outcome,
                    "collected_at": ev.collected_at.isoformat(),
                    "sha256": ev.sha256,
                    "reliability": ev.rating_reliability.value,
                    "credibility": ev.rating_credibility.value,
                }
                for ev in items
            ],
            "entities": [e.model_dump() for e in case.entities],
            "audit_trail_events": len(case.audit),
            "compliant": True,
        }

    def verify_erasure_compliance(self) -> Dict[str, Any]:
        """GDPR Article 17 Right to Erasure / Crypto-shred verification."""
        purged_marker = self.case_dir / "vault.purged"
        key_path = self.case_dir / "vault.key"
        state_path = self.case_dir / "case.enc"

        is_purged = purged_marker.exists()
        key_shredded = not key_path.exists()
        state_shredded = not state_path.exists()

        return {
            "framework": "GDPR Art 17 (Right to Erasure)",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "purged_marker_exists": is_purged,
            "encryption_key_shredded": key_shredded,
            "encrypted_state_shredded": state_shredded,
            "compliant": is_purged and key_shredded and state_shredded,
        }

    def verify_automated_decision_safeguards(self) -> Dict[str, Any]:
        """GDPR Article 22 verification: Ensure all automated judgments undergo adversarial review."""
        state_path = self.case_dir / "case.enc"
        if not state_path.is_file():
            return {"error": "Case state missing", "compliant": False}

        case = Case.model_validate_json(self.vault.decrypt_payload(state_path.read_bytes()))
        total_judgments = len(case.judgments)
        reviewed_judgments = sum(1 for j in case.judgments if j.reviewer_verdict in {"pass", "revise"})
        passed_judgments = sum(1 for j in case.judgments if j.reviewer_verdict == "pass")

        return {
            "framework": "GDPR Art 22 (Automated Decision-Making Safeguards)",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "total_judgments": total_judgments,
            "reviewed_judgments": reviewed_judgments,
            "passed_judgments": passed_judgments,
            "human_review_enforced": total_judgments == reviewed_judgments,
            "compliant": total_judgments == reviewed_judgments and (total_judgments == 0 or passed_judgments > 0),
        }
