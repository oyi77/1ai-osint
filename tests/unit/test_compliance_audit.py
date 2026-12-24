"""Unit tests for automated compliance report generator (GDPR/CCPA/UU PDP)."""

from pathlib import Path

from src.case.schema import Case, Confidence, Judgment, Likelihood, Requirement
from src.case.vault import EvidenceVault
from src.core.compliance_audit import ComplianceReportGenerator


def test_compliance_dsar_report(tmp_path: Path):
    vault = EvidenceVault(tmp_path)
    case = Case(
        case_id="CASE-COMPLIANCE-01",
        title="Compliance Test Case",
        subject="alice_doe",
        retention_days=30,
        requirements=[Requirement(pr_id="PR-01", question="Identify presence")],
    )
    ev = vault.capture(
        b"test data",
        case_id=case.case_id,
        pr_id="PR-01",
        source_type="manual",
        outcome="found",
    )
    case.evidence.append(ev)
    (tmp_path / "case.enc").write_bytes(vault.encrypt_payload(case.model_dump_json().encode("utf-8")))

    gen = ComplianceReportGenerator(tmp_path)
    report = gen.generate_dsar_report()

    assert report["compliant"] is True
    assert report["case_id"] == "CASE-COMPLIANCE-01"
    assert report["subject"] == "alice_doe"
    assert report["evidence_count"] == 1
    assert report["evidence_inventory"][0]["uid"] == ev.uid


def test_compliance_erasure_verification(tmp_path: Path):
    vault = EvidenceVault(tmp_path)
    case = Case(
        case_id="CASE-ERASURE-01",
        title="Erasure Test",
        subject="bob",
        requirements=[Requirement(pr_id="PR-01", question="Verify deletion")],
    )
    ev = vault.capture(
        b"delete me",
        case_id=case.case_id,
        pr_id="PR-01",
        source_type="manual",
    )
    case.evidence.append(ev)
    (tmp_path / "case.enc").write_bytes(vault.encrypt_payload(case.model_dump_json().encode("utf-8")))

    gen = ComplianceReportGenerator(tmp_path)
    pre = gen.verify_erasure_compliance()
    assert pre["compliant"] is False

    vault.purge(shred=True)
    (tmp_path / "case.enc").unlink(missing_ok=True)

    post = gen.verify_erasure_compliance()
    assert post["compliant"] is True
    assert post["purged_marker_exists"] is True
    assert post["encryption_key_shredded"] is True


def test_compliance_automated_decision_safeguards(tmp_path: Path):
    vault = EvidenceVault(tmp_path)
    j = Judgment(
        kj_id="KJ-001",
        pr_id="PR-01",
        hypothesis="Subject is operator",
        evidence_uids=["ev-1"],
        likelihood=Likelihood.LIKELY,
        confidence=Confidence.MODERATE,
        reasoning="Consistent evidence across multiple indicators.",
        what_would_change_it="Counter-evidence showing different geolocation.",
        reviewer_verdict="pass",
    )
    case = Case(
        case_id="CASE-ART22-01",
        title="Article 22 Test",
        subject="charlie",
        requirements=[Requirement(pr_id="PR-01", question="Analyze")],
        judgments=[j],
    )
    (tmp_path / "case.enc").write_bytes(vault.encrypt_payload(case.model_dump_json().encode("utf-8")))

    gen = ComplianceReportGenerator(tmp_path)
    audit = gen.verify_automated_decision_safeguards()
    assert audit["compliant"] is True
    assert audit["human_review_enforced"] is True
