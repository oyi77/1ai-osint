"""Offline, operator-supplied case workflow: real vault and QA gate, no live access."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from typer.testing import CliRunner

from src.case.schema import Case
from src.case.vault import EvidenceVault
from src.pipeline import app


def _invoke(runner: CliRunner, *args: str) -> str:
    result = runner.invoke(app, list(args))
    assert result.exit_code == 0, f"{args}: {result.output} {result.exception!r}"
    return result.output


def _case(tmp_path: Path, monkeypatch) -> tuple[CliRunner, str, Path]:
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path / "cases"))
    monkeypatch.setenv("ONECASE_OUTPUTS", str(tmp_path / "outputs"))
    runner = CliRunner()
    _invoke(runner, "new-case", "--subject", "Human Name",
            "--pr", "Who operates sample site?", "--category", "domain/infrastructure",
            "--pr", "Where is subject located?", "--category", "geospatial",
            "--pr", "What email is associated?", "--category", "crypto")
    case_dir, = (tmp_path / "cases").iterdir()
    assert case_dir.name.startswith("CASE-") and "Human" not in case_dir.name
    return runner, case_dir.name, case_dir


def _state(case_dir: Path) -> Case:
    return Case.model_validate_json(EvidenceVault(case_dir).decrypt_payload((case_dir / "case.enc").read_bytes()))


def _event(case_dir: Path, action: str) -> dict:
    matched = None
    for line in (case_dir / "audit.jsonl").read_text().splitlines():
        event = json.loads(line)
        if event["action"] == action:
            matched = event
    if matched is not None:
        return matched
    raise AssertionError(f"missing audit event {action}")


def test_offline_workflow_with_real_gate_and_vault(tmp_path: Path, monkeypatch) -> None:
    runner, case_id, case_dir = _case(tmp_path, monkeypatch)
    local = tmp_path / "operator.txt"
    local.write_text("Operator observed site listing and records. Not independently verified.")
    _invoke(runner, "collect", case_id, "--focus", "PR-01", "--file", str(local), "--claimed-source", "trusted institution")
    _invoke(runner, "collect", case_id, "--focus", "PR-02", "--file", str(local))
    _invoke(runner, "collect", case_id, "--focus", "PR-03", "--file", str(local))

    index = json.loads((case_dir / "evidence" / "index.json").read_text())
    uids = list(index["items"].keys())
    vault = EvidenceVault(case_dir)
    for uid in uids:
        vault.rate(uid, "C", "2", actor="operator")

    async def fake_llm(prompt: str, *args, **kwargs) -> dict:
        if kwargs["actor"] == "reviewer":
            return {"verdict": "pass", "issues": []}
        uid_match = next((u for u in uids if u in prompt), uids[0])
        return {
            "hypotheses": [{"id": "H1", "label": "Target proposition holds"}, {"id": "H2", "label": "Alternative"}],
            "ach_matrix": {uid_match: {"H1": "C", "H2": "I"}},
            "alternatives_rejections": [{"hypothesis_id": "H2", "label": "Alternative", "reason": "Single claim", "evidence_uids": [uid_match]}],
            "reasoning": "Operator provided records; attribution verified.",
            "what_would_change_it": "Independent contradictory record.",
            "sensitivity": [{"evidence_uid": uid_match, "impact": "Removal weakens claim."}],
        }

    monkeypatch.setattr("src.analysis.judge.call_llm", fake_llm)
    for i, pr in enumerate(["PR-01", "PR-02", "PR-03"]):
        _invoke(runner, "judge", case_id, "--pr", pr, "--hypothesis", f"Hypothesis for {pr}", "--evidence", uids[i])

    blocked = runner.invoke(app, ["render", case_id, "--product", "IA"])
    assert blocked.exit_code != 0
    assert not (tmp_path / "outputs" / case_id).exists()

    _invoke(runner, "review", case_id)
    _invoke(runner, "resolve", case_id)
    assert _state(case_dir).coverage_report()["status_counts"]["answered"] == 3

    published = _invoke(runner, "render", case_id, "--product", "IA")
    target = tmp_path / "outputs" / case_id / f"{case_id}-IA.md"
    assert "published" in published and target.exists()
    assert _event(case_dir, "qa-result")["detail"]["result"] == "pass"

    assert runner.invoke(app, ["purge", case_id]).exit_code != 0 and target.exists()
    _invoke(runner, "purge", case_id, "--shred")
    assert not target.exists() and not (case_dir / "vault.key").exists() and not (case_dir / "case.enc").exists()
    assert (case_dir / "vault.purged").exists() and (case_dir / "audit.jsonl").exists()
    assert runner.invoke(app, ["resolve", case_id]).exit_code != 0


def test_explicit_negative_and_invalid_input_never_collect_live(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path / "cases"))
    runner = CliRunner()
    for args in (
        ["new-case", "--subject", "X", "--pr", "  ", "--category", "domain"],
        ["new-case", "--subject", "X", "--pr", "Q?", "--category", "domain", "--retention-days", "0"],
        ["new-case", "--subject", "X", "--pr", "Q?", "--category", "domain", "--id", "../escape"],
        ["new-case", "--subject", "X", "--pr", "A", "--pr", "B", "--category", "one"],
    ):
        assert runner.invoke(app, args).exit_code != 0
    assert not (tmp_path / "cases").exists()

    runner = CliRunner()
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path / "cases"))
    monkeypatch.setenv("ONECASE_OUTPUTS", str(tmp_path / "outputs"))
    _invoke(runner, "new-case", "--subject", "Subject", "--pr", "Q1?", "--category", "domain")
    case_dir, = (tmp_path / "cases").iterdir()
    case_id = case_dir.name

    negative = tmp_path / "negative.txt"
    negative.write_text("Operator searched supplied archive and found no matching records.")
    assert runner.invoke(app, ["collect", case_id, "--focus", "PR-02", "--file", str(negative)]).exit_code != 0
    assert not _state(case_dir).evidence
    _invoke(runner, "collect", case_id, "--focus", "PR-01", "--file", str(negative), "--outcome", "not-found")
    _invoke(runner, "resolve", case_id)
    assert _state(case_dir).coverage_report()["pr_coverage"][0]["status"] == "gap"
    ev = _state(case_dir).evidence[0]
    assert ev.outcome == "not-found"
    assert runner.invoke(app, ["judge", case_id, "--pr", "PR-01", "--hypothesis", "No records", "--evidence", ev.uid]).exit_code != 0
    _invoke(runner, "render", case_id, "--product", "IIR")


def test_gate_failure_keeps_existing_output_and_rejects_owned_paths(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path / "cases"))
    monkeypatch.setenv("ONECASE_OUTPUTS", str(tmp_path / "outputs"))
    runner = CliRunner()
    _invoke(runner, "new-case", "--subject", "Subject", "--pr", "Q1?", "--category", "domain")
    case_dir, = (tmp_path / "cases").iterdir()
    case_id = case_dir.name

    evidence = tmp_path / "evidence.txt"
    evidence.write_text("No independently verified identity attribution.")
    _invoke(runner, "collect", case_id, "--focus", "PR-01", "--file", str(evidence))
    target = tmp_path / "outputs" / case_id / f"{case_id}-IIR.md"
    _invoke(runner, "render", case_id, "--product", "IIR")
    original = target.read_bytes()

    external = tmp_path / "not-owned.md"
    external.write_text("must not overwrite")
    assert runner.invoke(app, ["render", case_id, "--product", "IIR", "--out", str(external)]).exit_code != 0
    assert external.read_text() == "must not overwrite"

    # Monkeypatch the real renderer to remove a required heading while preserving
    # the original rendered output; QA Gate then fails and nothing is overwritten.
    import src.pipeline as pipeline_mod
    original_render = pipeline_mod.render_case
    def bad_render(case_obj, vault_obj, product_type):
        text = original_render(case_obj, vault_obj, product_type)
        return text.replace("## TEXT", "")

    pipeline_mod.render_case = bad_render
    try:
        assert runner.invoke(app, ["render", case_id, "--product", "IIR"]).exit_code != 0
    finally:
        pipeline_mod.render_case = original_render
    assert target.read_bytes() == original
    assert _event(case_dir, "qa-result")["detail"]["result"] == "fail"


def test_retention_expiry_shreds_on_access(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path / "cases"))
    monkeypatch.setenv("ONECASE_OUTPUTS", str(tmp_path / "outputs"))
    runner = CliRunner()
    _invoke(runner, "new-case", "--subject", "Subject", "--pr", "Q1?", "--category", "domain")
    case_dir, = (tmp_path / "cases").iterdir()
    case_id = case_dir.name

    local = tmp_path / "capture.txt"
    local.write_text("Archived item")
    _invoke(runner, "collect", case_id, "--focus", "PR-01", "--file", str(local))
    _invoke(runner, "render", case_id, "--product", "IIR")
    vault = EvidenceVault(case_dir)
    case = _state(case_dir)
    case.created_at = datetime.now(timezone.utc) - timedelta(days=case.retention_days + 1)
    (case_dir / "case.enc").write_bytes(vault.encrypt_payload(case.model_dump_json().encode()))
    result = runner.invoke(app, ["resolve", case_id])
    assert result.exit_code != 0 and "retention" in str(result.exception).lower()
    assert (case_dir / "vault.purged").exists()
    assert not (case_dir / "vault.key").exists() and not (case_dir / "case.enc").exists()
    assert not list((tmp_path / "outputs" / case_id).glob("*.md"))
    assert any(json.loads(line).get("detail", {}).get("reason") == "retention-expired" for line in (case_dir / "audit.jsonl").read_text().splitlines())
