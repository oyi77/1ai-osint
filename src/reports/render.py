"""Render reviewed case data as ICD 203 intelligence products."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from src.case.schema import Case, ProductType

STANDARD = """## Analytic standards used in this product
Likelihood terms use this exact seven-term scale: **remote**, **highly unlikely**, **unlikely**, **roughly even chance**, **likely**, **very likely**, **almost certain**. Likelihood describes chance; confidence describes evidentiary quality. They appear in separate sentences and are never assigned numeric percentages.

Confidence is **HIGH CONFIDENCE**, **MODERATE CONFIDENCE**, or **LOW CONFIDENCE**. Source reliability and information credibility use Admiralty ratings A–F/X and 1–6/X. Statements are typed: observed claims cite evidence; inference denotes analytic conclusions; assumption identifies an unsupported premise and states impact if wrong.

This is a local report implementation using ICD 203 analytic standards. It is not an FBI product, is not certified, and is not equivalent to any agency's system of record.
"""

class ReportError(ValueError):
    """Case cannot support a compliant product."""


def _get(obj: Any, key: str, default: Any = None) -> Any:
    return obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)


def _plain(value: Any) -> str:
    return value.value if isinstance(value, Enum) else str(value)


def _refs(case: Case, uids: list[str]) -> str:
    known = {e.uid for e in case.evidence}
    refs = [uid for uid in uids if uid in known]
    return ", ".join(f"[{uid}]" for uid in refs) or "Not identified during this investigation."


def _rating(ev: Any) -> str:
    return f"{_plain(_get(ev, 'rating_reliability', 'X'))}{_plain(_get(ev, 'rating_credibility', 'X'))}"


def _annex(case: Case) -> str:
    rows = ["| UID | Source | URL | SHA-256 | Rating | Collected |", "|---|---|---|---|---|---|"]
    for ev in case.evidence:
        rows.append(f"| {ev.uid} | {ev.source_type} | {ev.source_url or 'Not identified during this investigation.'} | `{ev.sha256}` | {_rating(ev)} | {ev.collected_at.isoformat()} |")
    return "\n".join(rows) if case.evidence else "Not identified during this investigation."


def _judgment(case: Case, j: Any, index: int) -> str:
    jid = _get(j, "kj_id", f"KJ-{index:03d}")
    hyp = _get(j, "hypothesis", "")
    likelihood = _plain(_get(j, "likelihood", ""))
    confidence = _plain(_get(j, "confidence", ""))
    evidence_uids = list(_get(j, "evidence_uids", []))
    why = _get(j, "reasoning", "")
    reverse = _get(j, "what_would_change_it", "")
    alts = _get(j, "alternatives_rejections", []) or []
    matrix = _get(j, "ach_matrix", {}) or {}
    alternative_lines = []
    for alt in alts:
        hid = _get(alt, "hypothesis_id", "")
        name = _get(alt, "hypothesis", "")
        reason = _get(alt, "reason", "")
        if name:
            alternative_lines.append(f"- **{hid}: {name}:** {reason}")
    alt_text = "\n".join(alternative_lines) if alternative_lines else "Not identified during this investigation."
    hypothesis_ids = list(dict.fromkeys(h for vals in matrix.values() for h in vals))
    matrix_rows = ["| Evidence | " + " | ".join(hypothesis_ids) + " |", "|---|" + "---|" * len(hypothesis_ids)]
    for uid, vals in matrix.items():
        matrix_rows.append(f"| [{uid}] | " + " | ".join(str(vals.get(h, "N")) for h in hypothesis_ids) + " |")
    ach = "\n".join(matrix_rows) if matrix else "Not identified during this investigation."
    return (
        f"### {jid} — {hyp}\n\n"
        f"[INFERENCE] We assess {likelihood} that {hyp}.\n\n"
        f"We have {confidence} in this judgment. {why} Evidence: {_refs(case, evidence_uids)}\n\n"
        f"**Alternative explanations and rejection:**\n{alt_text}\n\n"
        f"**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**\n{ach}\n\n"
        f"**Sensitivity / reversal indicator:** {reverse or 'Not identified during this investigation.'}\n"
    )


def render_case(case: Case, vault: Any, product: ProductType) -> str:
    """Render IA, IB, or IIR from case records; only reviewer-passed judgments publish."""
    product = ProductType(product)
    if any(_get(j, "reviewer_verdict", "pending") != "pass" for j in case.judgments):
        raise ReportError("Every judgment must pass review before any product renders")
    if product is ProductType.IA and not 3 <= len(case.judgments) <= 5:
        raise ReportError("IA requires three to five reviewed judgments")
    if product is ProductType.IB and len(case.judgments) != 1:
        raise ReportError("IB requires exactly one reviewed development judgment")
    if product is ProductType.IIR and case.judgments:
        raise ReportError("IIR cannot contain evaluated judgments")
    issued = datetime.now(timezone.utc).date().isoformat()
    refs = sorted({ev.uid for ev in case.evidence})
    product_name = {"IA": "intelligence_assessment", "IB": "intelligence_bulletin", "IIR": "iir"}[product.value]
    pnum = f"{case.case_id}-{product.value}-0001"
    handling = "COMMERCIAL-IN-CONFIDENCE"
    status = "RELEASED"
    urgency = "ROUTINE"
    if product is ProductType.IA:
        header = f"---\nproduct_type: {product_name}\ncase_id: {case.case_id}\nproduct_number: {pnum}\nhandling: {handling}\nproduced_on: {issued}\nstatus: {status}\n---\n\n"
    elif product is ProductType.IB:
        header = f"---\nproduct_type: {product_name}\ncase_id: {case.case_id}\nproduct_number: {pnum}\nhandling: {handling}\nproduced_on: {issued}\n---\n\n"
    else:
        header = f"---\nproduct_type: {product_name}\ncase_id: {case.case_id}\nproduct_number: {pnum}\nhandling: {handling}\nproduced_on: {issued}\nurgency: {urgency}\nevaluated: false\n---\n\n"
    requirements = "\n".join(f"- **{r.pr_id}:** {r.question} ({r.status})" for r in case.requirements) or "Not identified during this investigation."
    if product is ProductType.IIR:
        observations = []
        for ev in case.evidence:
            observations.append(f"[OBSERVED] Evidence {ev.uid} was collected from {ev.source_type}; source URL: {ev.source_url or 'Not identified during this investigation.'}; collection time: {ev.collected_at.isoformat()}; rating: {_rating(ev)}. [{ev.uid}]")
        body = "# INTELLIGENCE INFORMATION REPORT\n\n## TEXT\n\n" + ("\n\n".join(observations) or "Not identified during this investigation.")
        body += f"\n\n## REQUIREMENT / CASE TAGS\n\n{requirements}\n\n## EVIDENCE REGISTER\n\n{_annex(case)}\n\n## GAPS AND LIMITATIONS\n\nNot identified during this investigation.\n\n## Tear line\n\n**RELEASABLE PORTION:** Information was collected during this investigation.\n\n## End tear line\n\n{STANDARD}"
        return header + body
    rendered = [_judgment(case, j, i) for i, j in enumerate(case.judgments, 1)]
    if product is ProductType.IB:
        body = f"# INTELLIGENCE BULLETIN\n\n## SUMMARY\n\nThe reviewed development concerns {case.subject}.\n\n## THE BOTTOM LINE\n\n{rendered[0]}\n\n## DEVELOPMENT\n\n{requirements}\n\n## IMPLICATIONS AND GAPS\n\nCollection gaps and limitations: Not identified during this investigation.\n\n## EVIDENCE REGISTER\n\n{_annex(case)}\n\n{STANDARD}"
        return header + body
    judgments = "\n".join(rendered)
    findings = "\n".join(f"### {r.pr_id}: {r.question}\n\nEvidence relevant to this requirement: {_refs(case, refs)}\n\n[INFERENCE] Findings are limited to reviewed judgments below." for r in case.requirements) or "Not identified during this investigation."
    timeline = "\n".join(f"- {ev.data_date or ev.collected_at.date().isoformat()}: {ev.source_type} collection recorded. [{ev.uid}]" for ev in case.evidence) or "Not identified during this investigation."
    body = f"# INTELLIGENCE ASSESSMENT\n\n## KEY JUDGMENTS (BLUF)\n\n{judgments}\n\n## SCOPE, METHODOLOGY, AND LIMITATIONS\n\nRequirements: {requirements}\n\nLimitations and gaps: Not identified during this investigation.\n\n## SUBJECT OVERVIEW\n\nSubject: {case.subject}\n\n## DETAILED FINDINGS BY INTELLIGENCE REQUIREMENT\n\n{findings}\n\n## ANALYSIS OF COMPETING HYPOTHESES\n\n{judgments}\n\n## TIMELINE OF SUBJECT ACTIVITY\n\n{timeline}\n\n## NETWORK AND AFFILIATIONS\n\nNot identified during this investigation.\n\n## IMPLICATIONS AND RECOMMENDATIONS\n\nRecommendations: Not identified during this investigation.\n\n## GAPS AND OPEN QUESTIONS\n\nNot identified during this investigation.\n\n## ANNEX A — Footnotes evidentiary support\n\n{_annex(case)}\n\n## ANNEX B — ACH scoring matrices\n\n{judgments}\n\n## ANNEX C — Source and evaluation register\n\n{_annex(case)}\n\n## ANNEX D — Change/version log\n\nVersion 1.0; produced {issued}.\n\n{STANDARD}"
    return header + body
