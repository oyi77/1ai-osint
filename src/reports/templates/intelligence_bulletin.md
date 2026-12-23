---
product_type: Intelligence Bulletin
case_id: "{{case_id}}"
product_number: "{{case_id}}-IB-{{seq}}"
handling: "{{handling_caveat}}"
produced_by: 1ai-osint analysis engine
produced_on: "{{report_date}}"
---

<!--
IB (INTELLIGENCE BULLETIN) TEMPLATE
Purpose: brief (1-2 pages), evaluated note on a single development
or trend related to the case. No threat-warning tone — that is a
different product type.
-->

# INTELLIGENCE BULLETIN
## {{single development or trend headline}}

**Date of product:** {{report_date}}
**Timeframe of information:** {{start}} to {{end}}
**Handling marks:** {{handling_caveat}}
**Related IA/IIR:** {{product_number(s)}}

---

## SUMMARY (2–3 sentences)

{{What happened, and the ONE evaluated judgment about it. Judgments
in IBs DO carry estimative language and confidence — unlike an IIR.
Example: "We assess with MODERATE CONFIDENCE that the {{name}}
profile abandoned on {{date}} was operated by the subject after
{{corroborating point}}." }}

---

## THE BOTTOM LINE

- {{2–4 bulleted key judgments, each with likelihood term + confidence level}}

---

## DEVELOPMENT

{{1–3 short paragraphs — the observed sequence of events, typed
[OBSERVED]/[INFERENCE]/[ASSUMPTION] per the shared standard}}

Evidence supporting: [EV-xxxx], [EV-xxxx], [EV-xxxx]

---

## IMPLICATIONS FOR THE CASE

{{1 short paragraph: "so what" for the customer or investigation}}

## RECOMMENDED ACTIONS

- {{e.g. "Re-query {{platform}} for subject's display-name variants
  within 7 days; verify against image hash"}}

---

## FOOTNOTES

{{Full evidence footnotes for each claim, incl. URL, collection
date, Admiralty rating}}

{{handling_caveat}}
