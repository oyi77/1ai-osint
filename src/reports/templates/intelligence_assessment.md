---
product_type: Intelligence Assessment
case_id: "{{case_id}}"
product_number: "{{case_id}}-IA-{{seq}}"
subject: "{{subject_primary_identifier}}"
handling: "{{handling_caveat}}"              # e.g. COMMERCIAL-IN-CONFIDENCE
produced_by: 1ai-osint analysis engine
produced_on: "{{report_date}}"
collection_period: "{{collection_start}} to {{collection_end}}"
requirements_addressed: [{{PR-01}}, {{PR-02}}, {{PR-03}}]
status: DRAFT | REVIEWED | RELEASED
supersedes: "{{prior_product_number_or_none}}"
---

<!--
INTELLIGENCE ASSESSMENT (IA) — FULL DOSSIER TEMPLATE
Purpose: comprehensive, in-depth finished analysis of a subject.
Standard: ICD 203 analytic standards (see _shared_standard.md).
Fill every section. Delete nothing. Sections with no content get
"Not identified during this investigation" — never omitted.
-->

# INTELLIGENCE ASSESSMENT
## {{CASE TITLE — what this dossier is about}}

**Handling marks:** {{handling_caveat}}
**Date of information:** {{collection_start}}–{{collection_end}}
**Date of product:** {{report_date}}
**Case file:** {{case_id}}
**Prepared by:** {{analyst_or_engine_version}}

---

## KEY JUDGMENTS (BLUF)

<!-- Bottom Line Up Front: 3–5 one-sentence judgments.
     EACH must carry: likelihood term + confidence level, in
     separate sentences, per ICD 203. Example format: -->

1. **{{Subject}} is {{verdict}} the person operating {{account}}.**
   We assess with **HIGH CONFIDENCE** that this identification is
   correct; two independent corroboration points exist (see KJ-01).

2. **{{Subject}} resides in {{location}}.** We assess with
   **MODERATE CONFIDENCE**. The evidence places them in {{location}}
   between {{date}} and {{date}}; no contradicting data found (KJ-02).

3. **{{Subject}} is {{behavior/judgment}}.** We assess this is
   **likely**, with **LOW CONFIDENCE**, based on {{brief rationale}} (KJ-03).

<!-- Full reasoning and ACH matrices for each KJ appear in Section 4
     and Annexes B/C. -->
<!-- Alternatively considered: see Section 4.1 and Annex B. -->

---

## 1. SCOPE, METHODOLOGY, AND LIMITATIONS

**Intelligence requirement(s):** {{what questions this IA answers,
mapped to PRs}}

**Collection:** Based entirely on open-source information collected
{{collection_start}}–{{collection_end}} using {{methods: passive/active,
tools}}. All items preserved with SHA-256 content hashes and
timestamps in the case evidence vault; a full register is at Annex C.

**Information quality:**
- Primary sources: {{count}} ({{types}})
- Corroborated facts: {{count}}
- Single-source facts: {{count}}
- Source rating distribution: {{e.g. A1: 3 items, B2: 11 items, C3: 9 items}}

**Limitations to scope, methodology, and gaps:**
- {{gap/limitation — e.g. breach data is historical, not live view}}
- {{platforms where "absence of account" cannot be confirmed}}
- {{collection constraints}}

**Source-date caveat:** breach, archive, and registry data reflect
{{data dates}} and may not reflect the subject's current state as of
{{report_date}}.

---

## 2. SUBJECT OVERVIEW

| Field | Value | Basis |
|---|---|---|
| Primary identifier | {{name/handle}} | [OBSERVED] EV-xxxx |
| Aliases / handles | {{list, each with confirmed/probable/possible tag}} | EV-xxxx |
| Assessed age / DOB | {{value}} | [INFERENCE]/[OBSERVED] |
| Location(s) — known | {{value}} | [OBSERVED] EV-xxxx |
| Location(s) — assessed | {{value}} | [INFERENCE] — see KJ-02 |
| Associated emails | {{list}} | EV-xxxx |
| Associated phone | {{list}} | EV-xxxx |
| Languages | {{inferred from usage}} | [INFERENCE] |
| Occupation / activity | {{value}} | EV-xxxx |

**Identity confidence:** The desk assesses {{% or likelihood term}} that
all listed identifiers belong to one individual. Merges performed:
{{list of merged entities and merge confidence}}; unmerged/ambiguous
entities: {{list}}.

---

## 3. DETAILED FINDINGS BY INTELLIGENCE REQUIREMENT

### PR-01: {{requirement statement}}
<!-- Structure each requirement: observations → analysis → judgment -->

Supporting evidence (ordered by rating):
<!-- example rows -->
| Ref | What it shows | Rating | Collected | Notes |
|---|---|---|---|---|
| [EV-0031] | {{description, source URL in Annex C}} | B2 | {{collection_date}} | |
| [EV-0042] | {{description}} | A1 | {{collection_date}} | corroborates EV-0031 |

Analysis:
{{reasoning connecting the above evidence; type each statement
[OBSERVED]/[INFERENCE]/[ASSUMPTION]}}

Judgment (KJ-01): **{{conclusion with likelihood term}}**.
Confidence: **{{HIGH/MODERATE/LOW}}**, because {{basis}}.
What would change this judgment: {{promptly identifiable
indicators that would contradict or confirm}}.

<!-- repeat for each PR -->

### PR-02: {{requirement statement}} ...
### PR-03: {{requirement statement}} ...

---

## 4. ANALYSIS OF COMPETING HYPOTHESES (critical judgments only)

### KJ-01 — "{{judgment statement}}"

Competing hypotheses considered:
- H1: {{e.g. all listed accounts belong to subject}}
- H2: {{e.g. namesake / coincidental handle reuse}}
- H3: {{e.g. deliberate impersonation}}

Diagnosticity summary: evidence EV-0031, EV-0042 are consistent with
H1 but inconsistent with H2; no evidence supports H3, but absence
of evidence is not evidence of absence (collection gaps apply).

The desk assesses H1 is **the most likely explanation**, with
**{{confidence}} confidence**. Full scoring matrix: Annex B.

### 4.1 Alternatives considered and rejected
<!-- list with brief rationale; never leave this section without at
     least one alternative explanation -->

---

## 5. TIMELINE OF SUBJECT ACTIVITY

| Date/Period | Event | Source | Type | Confidence it involves subject |
|---|---|---|---|---|
| {{date}} | {{event}} | [EV-xxxx] | [OBSERVED] | confirmed |
| {{date}} | {{event}} | [EV-xxxx] | [OBSERVED] | probable |
| {{date}} | {{event}} | [EV-xxxx] | [INFERENCE] | possible |

Temporal pattern notes: {{analysis of frequency, activity windows,
gaps, geolocation traces over time}}

---

## 6. NETWORK AND AFFILIATIONS

<!-- relationships map derived from entity graph -->
| Entity | Relation | Basis | Rating |
|---|---|---|---|
| {{person/org}} | {{type}} | [EV-xxxx] | B2 |
| {{platform account}} | owned/likely owned/possible | [EV-xxxx] | B2 |

Notable patterns: {{e.g. consistent presence in X community,
communication patterns observable from public data}}

---

## 7. IMPLICATIONS AND RECOMMENDATIONS

Implications for the customer:
- {{what the target of the dossier can do or has done that matters
  to the requestor, expressed as judgment}}

Recommended further collection (feeds back to PRs):
- {{specific collection steps, tied to the gaps at Section 1}}

---

## 8. GAPS AND OPEN QUESTIONS

- {{Intelligence gap 1 — explicitly stated}}
- {{Intelligence gap 2}}

---

### ANNEX A — Footnotes to evidentiary support
{{Each evidence-referenced claim in the IA is linked here. Auto-
generated; each entry contains evidence UID, URL, SHA-256,
collection date, source rating.}}

### ANNEX B — ACH scoring matrices
{{auto-generated hypothesis × evidence consistency matrices for all
judgments requiring ACH}}

### ANNEX C — Source and evaluation register
| UID | Source | URL | SHA-256 | Rating | Collected |
|---|---|---|---|---|---|
| EV-0001 | {{name}} | {{url}} | {{hash}} | B2 | {{date}} |

### ANNEX D — Change/version log
| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | {{date}} | {{analyst/engine}} | initial release |

---

{{handling_caveat}}
Prepared with analytic standards modeled on ICD 203.
