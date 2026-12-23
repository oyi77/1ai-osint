"""Deterministic ACH and confidence rubric tests (fixed fixtures, no network)."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Dict

import httpx
import pytest

from src.analysis.judge import compute_ach_likelihood, compute_confidence, make_judgment, review_judgment
from src.analysis.llm import LLMCallCapError, call_llm
from src.case.schema import (
    Case,
    Confidence,
    Evidence,
    InfoCredibility,
    Likelihood,
    Requirement,
    SourceReliability,
)
from src.case.vault import EvidenceVault


def _ev(uid: str, credibility: str, reliability: str = "B", **kw) -> Evidence:
    if not re.fullmatch(r"EV-[0-9a-fA-F]{8}", uid):
        digits = re.sub(r"[^0-9a-fA-F]", "", uid)
        if len(digits) < 8:
            digits = (digits + "0123456789abcdef")[:8]
        uid = "EV-" + digits[-8:].lower()
    return Evidence(
        uid=uid,
        source_type="test:manual",
        sha256="a" * 64,
        content_path=f"/tmp/{uid}.enc",
        rating_reliability=SourceReliability(reliability),
        rating_credibility=InfoCredibility(credibility),
        **kw,
    )


@pytest.mark.parametrize(
    "matrix,hypotheses,expected",
    [
        # margin 0 -> roughly even
        ({"EV-012345a1": {"H1": "C", "H2": "C"}, "EV-89abcde1": {"H1": "N", "H2": "N"}}, ["H1", "H2"], Likelihood.ROUGHLY_EVEN_CHANCE),
        # margin 1 -> likely
        ({"EV-012345a1": {"H1": "C", "H2": "C"}, "EV-89abcde1": {"H1": "C", "H2": "N"}}, ["H1", "H2"], Likelihood.LIKELY),
        # margin 2 -> very likely (H1=2, H2=0 -> margin 2)
        ({"EV-012345a1": {"H1": "C", "H2": "N"}, "EV-89abcde1": {"H1": "C", "H2": "N"}}, ["H1", "H2"], Likelihood.VERY_LIKELY),
        # margin 3 -> almost certain
        ({"EV-012345a1": {"H1": "C", "H2": "I"}, "EV-89abcde1": {"H1": "C", "H2": "I"}, "EV-111111c1": {"H1": "C", "H2": "I"}}, ["H1", "H2"], Likelihood.ALMOST_CERTAIN),
        # floor: one survivor margin 0 upgrades very likely
        ({"EV-012345a1": {"H1": "C", "H2": "I"}, "EV-89abcde1": {"H1": "C", "H2": "N"}}, ["H1", "H2"], Likelihood.ALMOST_CERTAIN),
    ],
)
def test_ach_margin_mapping(matrix, hypotheses, expected):
    likelihood, scores, margin = compute_ach_likelihood(matrix, hypotheses)
    assert likelihood == expected
    assert set(scores) == set(hypotheses)


def test_margin_uses_nearest_runner_up_not_weakest():
    matrix = {
        "EV-012345a1": {"H1": "C", "H2": "C", "H3": "N"},
        "EV-89abcde1": {"H1": "C", "H2": "N", "H3": "I"},
        "EV-111111c1": {"H1": "C", "H2": "N", "H3": "I"},
    }
    likelihood, scores, margin = compute_ach_likelihood(matrix, ["H1", "H2", "H3"])
    assert scores == {"H1": 3, "H2": 1, "H3": -2}
    assert margin == 2
    assert likelihood == Likelihood.VERY_LIKELY


def test_ach_minimum_requirements():
    with pytest.raises(ValueError):
        compute_ach_likelihood({}, [])


def test_confidence_rubric_high_moderate_low():
    ev_map = {
        "EV-012345a1": _ev("EV-012345a1", "1", "A", corroborated_by=["EV-89abcde1"]),
        "EV-89abcde1": _ev("EV-89abcde1", "1", "A", corroborated_by=["EV-012345a1"]),
        "EV-111111c1": _ev("EV-111111c1", "2", "B"),
    }
    high_map = dict(ev_map)
    assert compute_confidence(["EV-012345a1", "EV-89abcde1", "EV-111111c1"], high_map) == Confidence.HIGH

    moderate_map = {"EV-012345a1": _ev("EV-012345a1", "1"), "EV-89abcde1": _ev("EV-89abcde1", "X")}
    assert compute_confidence(["EV-012345a1", "EV-89abcde1"], moderate_map) == Confidence.MODERATE

    low_map = {"EV-012345a1": _ev("EV-012345a1", "X"), "EV-89abcde1": _ev("EV-89abcde1", "X"), "EV-111111c1": _ev("EV-111111c1", "X")}
    assert compute_confidence(["EV-012345a1", "EV-89abcde1", "EV-111111c1"], low_map) == Confidence.LOW


def _client(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def test_cached_no_cached_retries_cap(tmp_path: Path, monkeypatch):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    vault = EvidenceVault(case_dir)
    vault.capture("init", "test:init")

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        body = json.loads(request.content)
        assert body["temperature"] == 0
        assert body["seed"] == 42
        return httpx.Response(200, json={
            "model": "test-model",
            "choices": [{"message": {"content": json.dumps({"ok": True, "calls": calls["n"]})}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 7},
        })

    transport = _client(handler)
    import os

    os.environ["LLM_BASE_URL"] = "http://localhost:11434/v1"
    os.environ["LLM_MODEL"] = "test-model"
    os.environ.pop("LLM_API_KEY", None)

    async def scenario():
        first = await call_llm("hello", case_id="c", case_dir=case_dir, transport=transport)
        assert first == {"ok": True, "calls": 1}
        second = await call_llm("hello", case_id="c", case_dir=case_dir, transport=transport)
        assert second == {"ok": True, "calls": 1}
        assert calls["n"] == 1
        await call_llm("world", case_id="c", case_dir=case_dir, transport=transport)
        assert calls["n"] == 2
        import json as _json

        budget_path = case_dir / "llm" / "budget.json"
        budget = _json.loads(budget_path.read_text())
        budget["used"] = 2
        budget["max"] = 2
        budget_path.write_text(_json.dumps(budget))
        with pytest.raises(LLMCallCapError):
            await call_llm("third", case_id="c", case_dir=case_dir, transport=transport)

    asyncio.run(scenario())


def test_retries_backoff_deterministic(tmp_path: Path, monkeypatch):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    vault = EvidenceVault(case_dir)
    vault.capture("init", "test:init")

    attempts = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        if len(attempts) < 3:
            return httpx.Response(503, json={"error": "transient"})
        return httpx.Response(200, json={
            "model": "test-model",
            "choices": [{"message": {"content": json.dumps({"ok": True})}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        })

    transport = _client(handler)
    import os

    os.environ["LLM_BASE_URL"] = "http://localhost:11434/v1"
    os.environ["LLM_MODEL"] = "test-model"
    os.environ.pop("LLM_API_KEY", None)
    os.environ["LLM_MAX_RETRIES"] = "3"

    async def scenario():
        import src.analysis.llm as llm_mod

        async def noop(_delay):
            return None

        llm_mod.asyncio.sleep = noop
        result = await call_llm("hello", case_id="c", case_dir=case_dir, transport=transport)
        assert result == {"ok": True}
        assert len(attempts) == 3

    asyncio.run(scenario())


def test_remote_requires_consent_and_https(tmp_path: Path, monkeypatch):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    vault = EvidenceVault(case_dir)
    vault.capture("init", "test:init")

    import os

    os.environ["LLM_BASE_URL"] = "https://api.example.com/v1"
    os.environ["LLM_MODEL"] = "m"
    os.environ.pop("LLM_ALLOW_REMOTE", None)
    with pytest.raises(Exception):
        asyncio.run(call_llm("x", case_id="c", case_dir=case_dir))
    os.environ["LLM_ALLOW_REMOTE"] = "1"
    os.environ["LLM_BASE_URL"] = "http://api.example.com/v1"
    with pytest.raises(Exception):
        asyncio.run(call_llm("x", case_id="c", case_dir=case_dir))


def _case(tmp_path: Path) -> Case:
    return Case(case_id="CASE-TEST", title="t", subject="s", requirements=[Requirement(pr_id="PR-01", question="Is account owned by subject?")])


def _case_evidence(tmp_path: Path) -> tuple[Case, Dict[str, Evidence]]:
    case = _case(tmp_path)
    ev_map = {}
    for uid, cred, corr in [
        ("EV-012345a1", "1", ["EV-89abcde1"]),
        ("EV-89abcde1", "1", ["EV-012345a1"]),
        ("EV-111111c1", "2", []),
        ("EV-222222d1", "2", []),
    ]:
        ev = _ev(uid, cred, corroborated_by=corr)
        case.evidence.append(ev)
        ev_map[uid] = ev
    return case, ev_map


def test_make_judgment_full_flow(tmp_path: Path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    vault = EvidenceVault(case_dir)
    vault.capture("init", "test:init")

    case, ev_map = _case_evidence(tmp_path)

    analyst_response = {
        "hypotheses": [{"id": "H1", "label": "Account owned"}, {"id": "H2", "label": "Collision"}],
        "ach_matrix": {
            "EV-012345a1": {"H1": "C", "H2": "C"},
            "EV-89abcde1": {"H1": "C", "H2": "I"},
            "EV-111111c1": {"H1": "N", "H2": "N"},
            "EV-222222d1": {"H1": "N", "H2": "N"},
        },
        "alternatives_rejections": [
            {"hypothesis_id": "H2", "label": "Collision", "reason": "conflict", "evidence_uids": ["EV-89abcde1"], "status": "survives"}
        ],
        "reasoning": "Moderate support for ownership.",
        "what_would_change_it": "If H2-consistent evidence appears.",
        "sensitivity": [{"evidence_uid": "EV-89abcde1", "impact": "mixed evidence"}],
    }

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        content = json.dumps(analyst_response) if calls["n"] == 1 else json.dumps({"verdict": "pass", "issues": []})
        return httpx.Response(200, json={
            "model": "test-model",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })

    transport = _client(handler)
    import os

    os.environ["LLM_BASE_URL"] = "http://localhost:11434/v1"
    os.environ["LLM_MODEL"] = "test-model"
    os.environ.pop("LLM_API_KEY", None)

    async def scenario():
        j = await make_judgment(
            case,
            "PR-01",
            "Account is owned by subject",
            list(ev_map),
            case_dir=case_dir,
            transport=transport,
        )
        assert j.likelihood == Likelihood.VERY_LIKELY
        assert j.confidence == Confidence.HIGH
        assert j.reviewer_verdict == "pending"
        assert j.ach_matrix

        reviewed = await review_judgment(case, j, case_dir=case_dir, transport=transport)
        assert reviewed.reviewer_verdict == "pass"

    asyncio.run(scenario())


def test_missing_evidence_raises(tmp_path: Path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    case = _case(tmp_path)
    ev_map = {"EV-012345a1": _ev("EV-012345a1", "1", "A")}
    case.evidence.append(ev_map["EV-012345a1"])
    with pytest.raises(ValueError):
        asyncio.run(make_judgment(case, "PR-01", "h", ["EV-012345a1", "EV-99999999"], case_dir=case_dir))


def test_no_found_evidence_raises(tmp_path: Path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    case = _case(tmp_path)
    ev_map = {
        "EV-012345a1": _ev("EV-012345a1", "1", "A", outcome="not-found"),
        "EV-89abcde1": _ev("EV-89abcde1", "1", "A", outcome="collector-failed"),
    }
    case.evidence.extend(ev_map.values())
    with pytest.raises(ValueError):
        asyncio.run(make_judgment(case, "PR-01", "h", list(ev_map), case_dir=case_dir))


def test_malformed_matrix_raises(tmp_path: Path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    vault = EvidenceVault(case_dir)
    vault.capture("init", "test:init")

    case = _case(tmp_path)
    ev_map = {"EV-012345a1": _ev("EV-012345a1", "1", "A")}
    case.evidence.append(ev_map["EV-012345a1"])

    bad = {
        "hypotheses": [{"id": "H1", "label": "x"}],
        "ach_matrix": {"EV-012345a1": {"H1": "X"}},
        "alternatives_rejections": [],
        "reasoning": "r",
        "what_would_change_it": "w",
        "sensitivity": [],
    }
    import os

    os.environ["LLM_BASE_URL"] = "http://localhost:11434/v1"
    os.environ["LLM_MODEL"] = "test-model"
    os.environ.pop("LLM_API_KEY", None)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "model": "test-model",
            "choices": [{"message": {"content": json.dumps(bad)}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        })

    transport = _client(handler)

    async def scenario():
        with pytest.raises(ValueError):
            await make_judgment(case, "PR-01", "h", ["EV-012345a1"], case_dir=case_dir, transport=transport)

    asyncio.run(scenario())
