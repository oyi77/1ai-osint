from __future__ import annotations

import json
from pathlib import Path

from src.reports.qa.validate import Gate

RULES = Path("src/reports/qa/gate_rules.yaml")


def _vault(path: Path) -> Path:
    vault = path / "evidence"
    (vault / "metadata").mkdir(parents=True)
    for uid in ("EV-11111111", "EV-22222222", "EV-33333333"):
        (vault / "metadata" / f"{uid}.json").write_text(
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
    return vault


def _findings(tmp_path: Path, body: str, vault: Path) -> list[dict]:
    path = tmp_path / "report.md"
    path.write_text(body, encoding="utf-8")
    return Gate(str(RULES), str(vault)).run(path)


def _good_prefix() -> str:
    return (
        "---\nproduct_type: intelligence_assessment\ncase_id: C1\nproduct_number: C1-IA-1\n"
        "handling: PUBLIC\nproduced_on: 2026-01-01\nstatus: RELEASED\n---\n"
        "\n## KEY JUDGMENTS (BLUF)\n\n"
        "### KJ-001 — test\n\n[INFERENCE] We assess likely that the subject is active.\n\n"
        "We have HIGH CONFIDENCE in this judgment. It rests on evidence: [EV-11111111].\n\n"
        "**Alternative explanations and rejection:**\n- H2: collision, rejected.\n\n"
        "**ACH matrix:**\n| Evidence | H1 | H2 |\n|---|---|---|\n| [EV-11111111] | C | I |\n\n"
        "**Sensitivity:** new evidence.\n\n"
        "## SCOPE, METHODOLOGY, AND LIMITATIONS\n\n[OBSERVED] Collection limitations and gaps are stated [EV-11111111].\n\n"
        "## GAPS AND OPEN QUESTIONS\n\nOpen question: verify location.\n\n## ANNEX C\n\n| UID | Source | SHA-256 | Collected | Rating |\n|---|---|---|---|---|\n| EV-11111111 | x | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | 2026-01-01 | A1 |\n"
    )


def test_gate_rejects_missing_handling(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    findings = _findings(tmp_path, _good_prefix().replace("handling: PUBLIC\n", ""), vault)
    assert any("front matter missing 'handling'" in f["message"] for f in findings if f["severity"] == "error")


def test_gate_rejects_iirols_without_urgency_or_flags(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    body = (
        "---\nproduct_type: iir\ncase_id: C1\nproduct_number: C1-IIR-1\nhandling: PUBLIC\nproduced_on: 2026-01-01\n"
        "evaluated: false\n---\n\n## TEXT\n\n[OBSERVED] Observation with evidence [EV-11111111].\n"
        "## Tear line\n\n**RELEASABLE PORTION:** One finding.\n\n## End tear line\n"
    )
    findings = _findings(tmp_path, body, vault)
    assert any("front matter missing 'urgency'" in f["message"] for f in findings if f["severity"] == "error")


def test_gate_rejects_confidence_same_sentence_as_likelihood(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    body = _good_prefix().replace(
        "[INFERENCE] We assess likely that the subject is active.\n\nWe have HIGH CONFIDENCE in this judgment.",
        "[INFERENCE] We assess likely with HIGH CONFIDENCE that the subject is active.",
    )
    findings = _findings(tmp_path, body, vault)
    assert any("combines likelihood and confidence in one sentence" in f["message"] for f in findings)


def test_gate_rejects_observed_without_evidence(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    body = _good_prefix().replace("[EV-11111111]", "")
    findings = _findings(tmp_path, body, vault)
    assert any("without evidence ref" in f["message"] for f in findings if f["severity"] == "error")


def test_gate_rejects_percent_with_likelihood(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    body = _good_prefix().replace("We assess likely that", "We assess likely with a 70% chance that")
    findings = _findings(tmp_path, body, vault)
    assert any("percentage" in f["message"].lower() for f in findings)


def test_gate_requires_ia_judgment_count(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    findings = _findings(tmp_path, _good_prefix(), vault)
    assert findings == [] or all(f["severity"] == "warning" for f in findings)
