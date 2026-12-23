---
product_type: intelligence_assessment
case_id: CASE-FIXTURE-1
product_number: CASE-FIXTURE-1-IA-0001
handling: COMMERCIAL-IN-CONFIDENCE
produced_on: 2026-12-16
status: RELEASED
---

# INTELLIGENCE ASSESSMENT

## KEY JUDGMENTS (BLUF)

### KJ-001 — the handle sample_handle is operated by the subject

[INFERENCE] We assess very likely that the handle sample_handle is operated by the subject.

We have HIGH CONFIDENCE in this judgment. Three independent collection points agree on the profile's biography and avatar, and no competing explanation survived scoring. Evidence: [EV-11111111], [EV-22222222]

**Alternative explanations and rejection:**
- **H2: coincidental handle reuse:** the profile biography repeats a detail observed only in subject reporting.
- **H3: deliberate impersonation:** the account predates the subject's first public appearance.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 | H3 |
|---|---|---|---|
| [EV-11111111] | C | I | I |
| [EV-22222222] | C | N | I |

**Sensitivity / reversal indicator:** A verified statement that the handle belongs to another person.

### KJ-002 — the subject resided in the reported city during 2025

[INFERENCE] We assess likely that the subject resided in the reported city during 2025.

We have MODERATE CONFIDENCE in this judgment. Two platform profiles and one registry record place the subject in the city; the registry record is historical and could be stale. Evidence: [EV-11111111], [EV-33333333]

**Alternative explanations and rejection:**
- **H2: travel rather than residence:** the profiles report a local timezone and a recurring local venue.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 |
|---|---|---|
| [EV-11111111] | C | N |
| [EV-33333333] | C | I |

**Sensitivity / reversal indicator:** A current address record outside the city.

### KJ-003 — the subject is associated with the identified email address

[INFERENCE] We assess roughly even chance that the subject is associated with the identified email address.

We have LOW CONFIDENCE in this judgment. The link rests on a single breach record with an unverified display name. Evidence: [EV-33333333]

**Alternative explanations and rejection:**
- **H2: shared mailbox:** the address appears in a shared organisational record.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 |
|---|---|---|
| [EV-33333333] | N | N |

**Sensitivity / reversal indicator:** A password-reset or ownership record tying the address to the subject.

## SCOPE, METHODOLOGY, AND LIMITATIONS

This assessment answers PR-01, PR-02, and PR-03 using passive open-source collection performed between 2026-11-01 and 2026-12-15. Every cited item is preserved with a SHA-256 hash and Admiralty rating in the case evidence vault.

Limitations and gaps: breach and registry data are historical snapshots and may not describe the subject's current state; absence of an account on a platform is not treated as verified absence.

## SUBJECT OVERVIEW

| Field | Value | Basis |
|---|---|---|
| Primary identifier | sample_handle | [OBSERVED] [EV-11111111] |
| Aliases | sample_alias | [OBSERVED] [EV-22222222] |
| Assessed location | reported city | [INFERENCE] see KJ-002 |
| Associated email | identified address | [INFERENCE] see KJ-003 |

## DETAILED FINDINGS BY INTELLIGENCE REQUIREMENT

### PR-01: Which accounts belong to the subject?

A profile under the handle sample_handle was observed with a biography matching subject reporting. [OBSERVED] [EV-11111111]

[INFERENCE] The profile is very likely operated by the subject.

We have HIGH CONFIDENCE in that finding.

### PR-02: Where has the subject resided?

Two profiles and one registry record report the same city. [OBSERVED] [EV-33333333]

[INFERENCE] The subject likely resided there during 2025.

We have MODERATE CONFIDENCE in that finding.

### PR-03: Which email address is associated with the subject?

One breach record contains the identified address and an unverified display name. [OBSERVED] [EV-33333333]

[INFERENCE] Association with the address is a roughly even chance.

We have LOW CONFIDENCE in that finding.

## ANALYSIS OF COMPETING HYPOTHESES

### KJ-001 — the handle sample_handle is operated by the subject

[INFERENCE] We assess very likely that the handle sample_handle is operated by the subject.

We have HIGH CONFIDENCE in this judgment. Three independent collection points agree on the profile's biography and avatar. Evidence: [EV-11111111], [EV-22222222]

**Alternative explanations and rejection:**
- **H2: coincidental handle reuse:** the profile biography repeats a detail observed only in subject reporting.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 | H3 |
|---|---|---|---|
| [EV-11111111] | C | I | I |
| [EV-22222222] | C | N | I |

**Sensitivity / reversal indicator:** A verified statement that the handle belongs to another person.

### KJ-002 — the subject resided in the reported city during 2025

[INFERENCE] We assess likely that the subject resided in the reported city during 2025.

We have MODERATE CONFIDENCE in this judgment. Two platform profiles and one registry record place the subject in the city. Evidence: [EV-11111111], [EV-33333333]

**Alternative explanations and rejection:**
- **H2: travel rather than residence:** the profiles report a local timezone and a recurring local venue.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 |
|---|---|---|
| [EV-11111111] | C | N |
| [EV-33333333] | C | I |

**Sensitivity / reversal indicator:** A current address record outside the city.

### KJ-003 — the subject is associated with the identified email address

[INFERENCE] We assess roughly even chance that the subject is associated with the identified email address.

We have LOW CONFIDENCE in this judgment. The link rests on a single breach record. Evidence: [EV-33333333]

**Alternative explanations and rejection:**
- **H2: shared mailbox:** the address appears in a shared organisational record.

**ACH matrix (C=consistent, I=inconsistent, N=non-diagnostic):**
| Evidence | H1 | H2 |
|---|---|---|
| [EV-33333333] | N | N |

**Sensitivity / reversal indicator:** A password-reset or ownership record tying the address to the subject.

## TIMELINE OF SUBJECT ACTIVITY

- 2024-06-02: account creation date recorded on the profile. [EV-11111111]
- 2025-03-14: city-level venue check-in recorded. [EV-33333333]
- 2026-11-01: latest profile snapshot collected. [EV-22222222]

## NETWORK AND AFFILIATIONS

- sample_alias — probable alternate handle. [EV-22222222]

## IMPLICATIONS AND RECOMMENDATIONS

Implications: the identified accounts can support further collection on the subject's public activity.

Recommended collection: request a current registry extract to test the residence judgment, and attempt a corroborating ownership record for the email address.

## GAPS AND OPEN QUESTIONS

- No live platform confirmation exists for the alias.
- The email association rests on a single unverified record.

## ANNEX A — Footnotes to evidentiary support

Every observed claim above cites an evidence reference listed in Annex C.

## ANNEX B — ACH scoring matrices

Matrices appear under each judgment in Section 4.

## ANNEX C — Source and evaluation register

| UID | Source | URL | SHA-256 | Rating | Collected |
|---|---|---|---|---|---|
| EV-11111111 | profile-collector | https://example.test/profile | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | A1 | 2026-11-01T00:00:00+00:00 |
| EV-22222222 | alias-collector | https://example.test/alias | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | B2 | 2026-11-15T00:00:00+00:00 |
| EV-33333333 | registry-collector | https://example.test/registry | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | B3 | 2026-12-01T00:00:00+00:00 |

## ANNEX D — Change/version log

Version 1.0, produced 2026-12-16.

## Analytic standards used in this product

Likelihood terms use this exact seven-term scale: remote, highly unlikely, unlikely, roughly even chance, likely, very likely, almost certain. Likelihood describes chance; confidence describes evidentiary quality. They appear in separate sentences and are never assigned numeric percentages.

Confidence is HIGH CONFIDENCE, MODERATE CONFIDENCE, or LOW CONFIDENCE. Source reliability and information credibility use Admiralty ratings A–F/X and 1–6/X. Statements are typed: observed claims cite evidence; inference denotes analytic conclusions; assumption identifies an unsupported premise and states impact if wrong.

This is a local report implementation using ICD 203 analytic standards. It is not an FBI product, is not certified, and is not equivalent to any agency's system of record.
