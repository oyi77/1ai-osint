from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from src.case.schema import Case, Confidence, Judgment, Likelihood, ProductType, Requirement
from src.case.vault import EvidenceVault
from src.reports.qa.validate import Gate
from src.reports.render import ReportError, render_case

RULES = Path("src/reports/qa/gate_rules.yaml")
FIXTURES = Path("tests/fixtures")
GOOD_UIDS = ["EV-11111111", "EV-22222222", "EV-33333333"]


def _vault(tmp_path: Path) -> tuple[EvidenceVault, list[str]]:
    vault = EvidenceVault(tmp_path / "case")
    uids = []
    for index, text in enumerate(["observation one", "observation two", "observation three"], 1):
        ev = vault.capture(text, "test:source", url=f"https://example.test/{index}", reliability="A", credibility="1", actor="test", case_id="case")
        uids.append(ev.uid)
    return vault, uids


def _case(vault: EvidenceVault, uids: list[str], *, review: str = "pass") -> Case:
    case = Case(
        case_id="case",
        title="Test case",
        subject="subject_handle",
        requirements=[Requirement(pr_id="PR-01", question="Who is subject?", status="answered")],
        evidence=[vault.get(uid) for uid in uids],
    )
    for index, uid in enumerate(uids, 1):
        ev_uids = [uids[0], uids[min(1, len(uids) - 1)]]
        case.judgments.append(
            Judgment(
                kj_id=f"KJ-{index:03d}",
                hypothesis=f"subject is account {index}",
                evidence_uids=ev_uids,
                likelihood=Likelihood.LIKELY,
                confidence=Confidence.MODERATE,
                reasoning="Consistent observations and independent corroboration.",
                what_would_change_it="A verified contradiction.",
                alternatives_rejections=[
                    {
                        "hypothesis_id": "H2",
                        "hypothesis": "name collision",
                        "reason": "No independent evidence supports collision.",
                        "evidence_uids": [uids[0]],
                        "status": "rejected",
                    }
                ],
                ach_matrix={uids[0]: {"H1": "C", "H2": "I"}},
                sensitivity=[uids[0]],
                reviewer_verdict=review,
                pr_id="PR-01",
                hypothesis_id="H1",
            )
        )
    return case


def _errors(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f["severity"] == "error"]


def test_render_ia_passes_gate(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    report = render_case(_case(vault, uids), vault, ProductType.IA)
    path = tmp_path / "ia.md"
    path.write_text(report, encoding="utf-8")
    assert _errors(Gate(str(RULES), str(tmp_path / "case" / "evidence")).run(path)) == []
    assert "## KEY JUDGMENTS (BLUF)" in report
    assert "## ANNEX C" in report
    assert "not certified" in report


def test_render_rejects_pending_review_and_ia_count(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    case = _case(vault, uids, review="revise: weak")
    with pytest.raises(ReportError, match="pass review"):
        render_case(case, vault, ProductType.IA)

    case = _case(vault, uids[:2])
    with pytest.raises(ReportError, match="three to five"):
        render_case(case, vault, ProductType.IA)


def test_render_ib_requires_single_development(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    case = _case(vault, uids[:1])
    assert "## THE BOTTOM LINE" in render_case(case, vault, ProductType.IB)
    case.judgments.append(case.judgments[0])
    with pytest.raises(ReportError, match="exactly one"):
        render_case(case, vault, ProductType.IB)


def test_render_iir_has_no_judgments_and_tear_line(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    case = _case(vault, uids[:1])
    case.judgments = []
    report = render_case(case, vault, ProductType.IIR)
    assert "evaluated: false" in report
    assert "## Tear line" in report and "## End tear line" in report
    assert "KJ-" not in report
    assert "We assess" not in report
    path = tmp_path / "iir.md"
    path.write_text(report, encoding="utf-8")
    assert _errors(Gate(str(RULES), str(tmp_path / "case" / "evidence")).run(path)) == []


def test_render_iir_rejects_evaluated_judgment(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    with pytest.raises(ReportError, match="IIR cannot contain"):
        render_case(_case(vault, uids[:1]), vault, ProductType.IIR)


def test_fixtures_are_handwritten_and_good_passes(tmp_path: Path) -> None:
    good = (FIXTURES / "sample_report_good.md").read_text(encoding="utf-8")
    bad = (FIXTURES / "sample_report_bad.md").read_text(encoding="utf-8")
    assert "{{" not in good and "{{" not in bad
    assert "sample_report" not in good and "sample_report" not in bad

    vault_dir = tmp_path / "vault"
    (vault_dir / "metadata").mkdir(parents=True)
    for uid in GOOD_UIDS:
        (vault_dir / "metadata" / f"{uid}.json").write_text(
            json.dumps(
                {
                    "uid": uid,
                    "source_type": "test:source",
                    "source_url": "https://example.test/item",
                    "collection_method": "passive",
                    "collected_at": "2026-12-01T00:00:00+00:00",
                    "data_date": "2026-11-01",
                    "sha256": "a" * 64,
                    "content_path": f"evidence/{uid}.enc",
                    "rating_reliability": "A",
                    "rating_credibility": "1",
                }
            ),
            encoding="utf-8",
        )

    good_path = tmp_path / "good.md"
    good_path.write_text(good, encoding="utf-8")
    assert _errors(Gate(str(RULES), str(vault_dir)).run(good_path)) == []

    bad_path = tmp_path / "bad.md"
    bad_path.write_text(bad, encoding="utf-8")
    bad_errors = _errors(Gate(str(RULES), str(vault_dir)).run(bad_path))
    assert bad_errors
    messages = " ".join(f["message"] for f in bad_errors)
    assert "missing standardized likelihood" in messages or "no judgment blocks" in messages


def test_gate_rejects_broken_ref_and_placeholder(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    case = _case(vault, uids[:1])
    case.judgments = []
    report = render_case(case, vault, ProductType.IIR)
    report = report.replace(f"[{uids[0]}]", "[EV-ffffffff]").replace("## TEXT", "## TEXT\n\n{{placeholder}}")
    path = tmp_path / "bad_ref.md"
    path.write_text(report, encoding="utf-8")
    errors = _errors(Gate(str(RULES), str(tmp_path / "case" / "evidence")).run(path))
    assert any("does not resolve" in f["message"] for f in errors)
    assert any("placeholder" in f["message"] for f in errors)


def test_gate_semantic_hook_fail_closed(tmp_path: Path) -> None:
    vault, uids = _vault(tmp_path)
    case = _case(vault, uids[:1])
    case.judgments = []
    path = tmp_path / "hook.md"
    path.write_text(render_case(case, vault, ProductType.IIR), encoding="utf-8")

    hook = tmp_path / "hook.sh"
    hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    old = os.environ.get("QA_LLM_HOOK")
    os.environ["QA_LLM_HOOK"] = str(hook)
    gate = Gate(str(RULES), str(tmp_path / "case" / "evidence"))
    try:
        gate.run(path)
    finally:
        if old is None:
            os.environ.pop("QA_LLM_HOOK", None)
        else:
            os.environ["QA_LLM_HOOK"] = old
    assert any(f["rule"] == "ICD203-LLM" and f["severity"] == "error" for f in gate.findings)
