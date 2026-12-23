---
product_type: Intelligence Information Report
case_id: "{{case_id}}"
product_number: "{{case_id}}-IIR-{{seq}}"
handling: "{{handling_caveat}}"
produced_by: 1ai-osint collector
produced_on: "{{report_date}}"
urgency: ROUTINE | PRIORITY | IMMEDIATE
evaluated: false   # IIRs are UNEVALUATED raw intelligence by definition
---

<!--
IIR (INTELLIGENCE INFORMATION REPORT) TEMPLATE
Purpose: report raw, time-sensitive, UNEVALUATED field intelligence
before full analysis. Short. Fast. Every item stays unevaluated —
analysis happens later in an IA or IB.
-->

# INTELLIGENCE INFORMATION REPORT
## {{finding headline — what was observed}}

**Date/time of information:** {{event date/time}}
**Date/time of report:** {{report_date}}
**Source:** {{collection tool / method}}
**Source reliability:** {{A–F, X}} | **Information credibility:** {{1–6, X}}

> **NOTE: UNEVALUATED INFORMATION.** This report contains raw,
> unevaluated raw intelligence information. It has not been
> analyzed or corroborated by the assessment desk. It may be
> confirmed or contradicted by subsequent reporting.

---

## TEXT

{{3–10 sentences. Descriptive. No judgments, no likelihood terms,
no inferences — observations only. Place each claim adjacent to its
evidence reference. Examples: "A profile under the handle {{handle}}
was observed on {{platform}} at {{URL}} [EV-00xx]. The profile
bio states {{verbatim quote}} [EV-00xx]." }}

---

## DETAILS

| Field | Value | Evidence |
|---|---|---|
| Observed entity | {{user/account/domain}} | [EV-xxxx] |
| Platform/location | {{platform}} | [EV-xxxx] |
| Identifiers captured | {{emails, phones, image hashes}} | [EV-xxxx] |
| Full capture | archived to case evidence vault | [EV-xxxx] |

## REQUIREMENT / CASE TAGS
{{PR-xx tags this finding may bear on; case entities linked}}

---

────────────► tear line ◄────────────

<!--
TEAR LINE — content below may be separated and shared with
recipients who are not cleared for the full report. Content above
the tear line remains protected handling.
-->

**RELEASABLE PORTION (basic finding, one plain sentence, excluding
sensitive detail):**
{{e.g. "An account believed to belong to the subject was identified
on {{platform}} on {{date}}."}}

────────────► end tear line ◄────────────

## COMMENTS

{{one short note: why this matters / perishability of the data /
suggested next collection step — explicitly labeled analyst comment,
not analysis}}

## FIELD COMMENTS

{{optional comments from collector, if manual collection}}

{{handling_caveat}}
