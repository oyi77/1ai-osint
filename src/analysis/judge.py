"""ICD 203 analyst (proposal) and reviewer (red team) engines.

make_judgment / review_judgment orchestrate separated prompts, compute
confidence and likelihood deterministically via rubric and ACH scoring.
LLM never selects confidence or final likelihood.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.case.schema import (
    Case,
    Confidence,
    Evidence,
    Judgment,
    Likelihood,
)

from .llm import call_llm

_SYSTEM_ANALYST = (
    "You are a senior ICD 203 intelligence analyst. Follow JSON schema exactly. "
    "Do not select confidence or final likelihood; engine computes deterministically. "
    "Identify at least two competing hypotheses; identity assessment H1: Ownership, "
    "H2: Name Collision, H3: Impersonation."
)
_SYSTEM_REVIEWER = (
    "You are an adversarial intelligence reviewer. Examine ACH matrix, evidence ratings, "
    "and reasoning for circular sourcing, confirmation bias, non-diagnostic evidence, or "
    "ignored alternatives. Output only JSON."
)
_ACH_CELLS = ("C", "I", "N", "-")


def compute_confidence(evidence_uids: Sequence[str], evidence_map: Dict[str, Evidence]) -> Confidence:
    """Deterministic confidence from Admiralty credibility and corroboration."""
    rated = [evidence_map[uid] for uid in evidence_uids if uid in evidence_map]
    if not rated:
        return Confidence.LOW
    credibility_1_2 = [e for e in rated if str(e.rating_credibility.value) in ("1", "2")]
    unrated = [e for e in rated if str(e.rating_credibility.value) in ("X", "6") or e.rating_reliability.value in ("X", "F")]
    corroborated = sum(1 for e in rated if str(e.rating_credibility.value) == "1" or bool(e.corroborated_by))
    if len(credibility_1_2) >= 3 and corroborated >= 2 and not unrated:
        return Confidence.HIGH
    if credibility_1_2 and len(unrated) <= len(rated) / 2:
        return Confidence.MODERATE
    return Confidence.LOW


def compute_ach_scores(ach_matrix: Dict[str, Dict[str, str]], hypotheses: Sequence[str]) -> Dict[str, int]:
    """Score hypotheses: C=+1, I=-1, N=0, -=0."""
    scores = {h: 0 for h in hypotheses}
    for ratings in ach_matrix.values():
        for h, cell in ratings.items():
            if h in scores:
                scores[h] += 1 if cell == "C" else (-1 if cell == "I" else 0)
    return scores


def compute_ach_likelihood(
    ach_matrix: Dict[str, Dict[str, str]],
    hypotheses: Sequence[str],
) -> Tuple[Likelihood, Dict[str, int], int]:
    """ACH margin (winner minus nearest runner-up) mapped to an ICD 203 term."""
    if not hypotheses:
        raise ValueError("At least one hypothesis is required for ACH scoring")
    scores = compute_ach_scores(ach_matrix, hypotheses)
    ordered = sorted(scores.values(), reverse=True)
    winner = ordered[0]
    runner = ordered[1] if len(ordered) > 1 else winner
    margin = winner - runner

    if margin == 0:
        likelihood = Likelihood.ROUGHLY_EVEN_CHANCE
    elif margin == 1:
        likelihood = Likelihood.LIKELY
    elif margin == 2:
        likelihood = Likelihood.VERY_LIKELY
    else:
        likelihood = Likelihood.ALMOST_CERTAIN

    if len(hypotheses) > 1 and sum(1 for h in hypotheses if scores[h] >= 0) == 1:
        if likelihood in (Likelihood.ROUGHLY_EVEN_CHANCE, Likelihood.LIKELY):
            likelihood = Likelihood.VERY_LIKELY
    return likelihood, scores, margin


def _digests(evidence_uids: Sequence[str], evidence_map: Dict[str, Evidence]) -> List[Dict[str, Any]]:
    out = []
    for uid in evidence_uids:
        ev = evidence_map.get(uid)
        if ev:
            out.append(
                {
                    "uid": uid,
                    "source_type": ev.source_type,
                    "url": ev.source_url,
                    "reliability": ev.rating_reliability.value if ev.rating_reliability else None,
                    "credibility": ev.rating_credibility.value if ev.rating_credibility else None,
                    "outcome": ev.outcome,
                    "sha256": ev.sha256[:16] if ev.sha256 else None,
                }
            )
    return out


def _build_hypotheses(pr_id: str, question: str, initial_hypothesis: str) -> List[Dict[str, str]]:
    hyps = [{"hypothesis_id": "H1", "hypothesis": initial_hypothesis}]
    if "identit" in question.lower() or "owner" in question.lower():
        hyps.append({"hypothesis_id": "H2", "hypothesis": "Name collision / mistaken identity"})
        hyps.append({"hypothesis_id": "H3", "hypothesis": "Impersonation / false flag"})
    else:
        hyps.append({"hypothesis_id": "H2", "hypothesis": "Alternative explanation"})
    return hyps


def _analyst_prompt(pr_id: str, question: str, hypothesis: str, evidence_digest: List[Dict[str, Any]], hypothesis_list: List[Dict[str, str]]) -> str:
    hyps_text = "\n".join(f"- {h['hypothesis_id']}: {h['hypothesis']}" for h in hypothesis_list)
    return f"""REQUIREMENT: {pr_id}
QUESTION: {question}
INITIAL HYPOTHESIS: {hypothesis}
CANDIDATE HYPOTHESES:
{hyps_text}

RATED EVIDENCE:
{json.dumps(evidence_digest, indent=2)}

TASK: Populate ACH matrix scoring every evidence item against every hypothesis as C, I, N, or -. Also list alternatives_rejections, reasoning, what_would_change_it, and sensitivity. Return strict JSON.
"""


def _reviewer_prompt(pr_id: str, question: str, judgment_json: Dict[str, Any], evidence_digest: List[Dict[str, Any]]) -> str:
    return f"""REQUIREMENT: {pr_id}
QUESTION: {question}

JUDGMENT:
{json.dumps(judgment_json, indent=2, default=str)}

EVIDENCE:
{json.dumps(evidence_digest, indent=2)}

Review adversarially for circular sourcing, confirmation bias, non-diagnostic evidence, hidden assumptions, or ignored alternatives.
Return JSON only: {{"verdict": "pass" or "revise: <reason>", "issues": ["string"]}}
"""


def _validate_analyst_response(raw: Dict[str, Any], hyp_ids: Sequence[str]) -> Tuple[Dict[str, Dict[str, str]], List[Dict[str, Any]], List[str]]:
    if not isinstance(raw, dict) or "ach_matrix" not in raw:
        raise ValueError("Analyst response missing ach_matrix")
    ach = raw["ach_matrix"]
    if not isinstance(ach, dict) or not ach:
        raise ValueError("Empty ACH matrix")
    for uid, ratings in ach.items():
        if not isinstance(ratings, dict):
            raise ValueError(f"ACH row for {uid} must be a dict")
        for h, score in ratings.items():
            if score not in _ACH_CELLS:
                raise ValueError(f"Invalid ACH score {score!r} for {uid}/{h}")
    alternatives = []
    for alt in raw.get("alternatives_rejections") or []:
        if isinstance(alt, dict):
            hid = str(alt.get("hypothesis_id", ""))
            alternatives.append(
                {
                    "hypothesis_id": hid,
                    "hypothesis": str(alt.get("label") or alt.get("hypothesis") or ""),
                    "reason": str(alt.get("reason") or ""),
                    "evidence_uids": list(alt.get("evidence_uids") or []),
                    "status": str(alt.get("status", "rejected")),
                }
            )
    sensitivity = []
    for s in raw.get("sensitivity") or []:
        if isinstance(s, dict) and "evidence_uid" in s:
            sensitivity.append(str(s.get("impact", "")))
        elif isinstance(s, str):
            sensitivity.append(s)
    return ach, alternatives, sensitivity


async def make_judgment(
    case: Case,
    pr_id: str,
    hypothesis: str,
    evidence_uids: Optional[Sequence[str]] = None,
    *,
    case_dir: Path,
    transport=None,
) -> Judgment:
    """Generate judgment via analyst LLM, compute confidence/likelihood deterministically."""
    evidence_map = {ev.uid: ev for ev in case.evidence}
    uids_to_use = list(evidence_uids) if evidence_uids is not None else list(evidence_map)
    missing = [u for u in uids_to_use if u not in evidence_map]
    if missing:
        raise ValueError(f"Evidence UIDs not found in case evidence: {missing}")

    usable = [u for u in uids_to_use if evidence_map[u].outcome == "found"]
    if not usable:
        raise ValueError("No evidence with outcome 'found' can support a judgment")

    question = next((r.question for r in case.requirements if r.pr_id == pr_id), "")
    hyps = _build_hypotheses(pr_id, question, hypothesis)
    hyp_ids = [h["hypothesis_id"] for h in hyps]

    digest = _digests(usable, evidence_map)
    prompt = _analyst_prompt(pr_id, question, hypothesis, digest, hyps)

    response = await call_llm(
        prompt,
        response_format="json_object",
        case_id=case.case_id,
        case_dir=case_dir,
        actor="analyst",
        system_prompt=_SYSTEM_ANALYST,
        transport=transport,
    )

    ach_matrix, alternatives, sensitivity = _validate_analyst_response(response, hyp_ids)

    # Rebuild matrix for usable UIDs
    matrix = {}
    for uid in usable:
        if uid in ach_matrix:
            matrix[uid] = {h: ach_matrix[uid].get(h, "N") for h in hyp_ids}
        else:
            matrix[uid] = {h: "N" for h in hyp_ids}

    likelihood, scores, _ = compute_ach_likelihood(matrix, hyp_ids)
    confidence = compute_confidence(usable, evidence_map)

    for alt in alternatives:
        hid = alt["hypothesis_id"]
        if hid in scores:
            alt["status"] = "survives" if scores[hid] >= 0 else "rejected"

    kj_id = f"KJ-{len(case.judgments) + 1:03d}"
    return Judgment(
        kj_id=kj_id,
        pr_id=pr_id,
        hypothesis_id=hyp_ids[0],
        hypothesis=hypothesis,
        evidence_uids=list(usable),
        likelihood=likelihood,
        confidence=confidence,
        reasoning=str(response.get("reasoning", "Derived ACH analysis")),
        what_would_change_it=str(response.get("what_would_change_it", "Conflicting evidence")),
        alternatives_rejections=alternatives,
        ach_matrix=matrix,
        sensitivity=sensitivity,
        reviewer_verdict="pending",
    )


async def review_judgment(
    case: Case,
    judgment: Judgment,
    *,
    case_dir: Path,
    transport=None,
) -> Judgment:
    """Adversarial peer review; sets reviewer_verdict."""
    evidence_map = {ev.uid: ev for ev in case.evidence}
    evidence_digest = _digests(judgment.evidence_uids, evidence_map)
    question = next((r.question for r in case.requirements if r.pr_id == judgment.pr_id), "")
    prompt = _reviewer_prompt(judgment.pr_id, question, judgment.model_dump(mode="json"), evidence_digest)

    response = await call_llm(
        prompt,
        response_format="json_object",
        case_id=case.case_id,
        case_dir=case_dir,
        actor="reviewer",
        system_prompt=_SYSTEM_REVIEWER,
        transport=transport,
    )

    verdict = response.get("verdict", "revise: no verdict")
    if not isinstance(verdict, str):
        verdict = "revise: invalid format"
    judgment.reviewer_verdict = verdict.strip()
    return judgment
