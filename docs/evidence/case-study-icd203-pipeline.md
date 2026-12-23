# Case Study: ICD 203 Intelligence Pipeline (`1ai`)

## Problem

Open-source investigators capture raw intelligence (leaks, usernames, breach
hits) without a structured tradecraft layer: no Admiralty source/information
ratings, no Analysis of Competing Hypotheses (ACH), no deterministic confidence,
no adversarial red-team review, and no gated rendering of finished intelligence
products (IA / IB / IIR). Outputs look like simple lookup lists rather than
finished intelligence, and there is no auditable chain from claim back to
hashed, rated evidence.

## Solution

A separate, offline `1ai` CLI (`src/pipeline.py`) implementing the ICD 203
analytic cycle on top of the existing `1ai-osint` collectors:

- `new-case` — create an encrypted case with Priority Requirements (PRs),
  retention, and OPSEC policy.
- `collect` — capture operator-supplied evidence into an AES-256-GCM encrypted,
  write-once vault with SHA-256 hashing, Admiralty (A–F/X / 1–6/X) ratings,
  atomic index writes, and fcntl file locking for concurrent safety.
- `resolve` — reconcile PR coverage against vault evidence; never performs
  unprompted live target collection (passive-by-default OPSEC).
- `judge` — LLM-proposed ACH matrix + alternatives; the engine deterministically
  computes likelihood (from ACH margin) and confidence (from credibility +
  corroboration rubric). LLM never sets likelihood or confidence.
- `review` — adversarial peer review sets `reviewer_verdict` ("pass" /
  "revise: <reason>").
- `render` — publish IA / IB / IIR Markdown only after every judgment passes
  review AND the QA gate (`gate_rules.yaml`) passes; gate failures block
  publication.
- `purge --shred` — crypto-shred (delete vault key + case state), retaining an
  audit tombstone and evidence hashes for proof of existence.

LLM calls are temperature=0, cached per (prompt, model, format), audited, and
capped by `MAX_LLM_CALLS` (default 100), which stops the pipeline explicitly
when reached.

## Real Data Flow

```
[Input]  Operator supplies evidence file + case requirements (PRs)
         │
[Process] 1ai new-case      → encrypted case dir + vault.key
         1ai collect        → AES-GCM ciphertext + metadata.json (sha256,
                              ratings, provenance) + atomic index.json
         1ai resolve        → PR coverage report (open/answered/gap)
         1ai judge          → analyst LLM proposes ACH matrix + reasoning;
                              engine computes likelihood + confidence
                              deterministically
         1ai review         → reviewer LLM sets pass / revise verdict
         1ai render -- IA   → QA gate (gate_rules.yaml) → Markdown product
                              only if all judgments passed review
[Output]  cases/CASE-*/evidence/  (encrypted, hashed, rated)
          outputs/CASE-*-IA.md    (QA-gated intelligence assessment)
          cases/CASE-*/audit.jsonl (append-only audit trail)
```

Example (from verification receipts):

```
$ 1ai new-case --subject researcher-alice --pr "What is alice's identity?" --id CASE-EVID
created CASE-EVID (2 requirement(s)) at cases/CASE-EVID

$ 1ai collect CASE-EVID --focus PR-01 --file evidence.txt --module sherlock --outcome found
captured EV-f8ba4b59 for PR-01: found

$ 1ai render CASE-EVID --product IA   (after judge ×N + review pass)
published outputs/CASE-EVID/CASE-EVID-IA.md

$ 1ai purge CASE-EVID --shred
purged CASE-EVID: {...shredded_files [...], audit_tombstone: true, purged: true}
```

## Business Impact

- Claims are traceable: every `[OBSERVED]` statement cites a vault evidence UID
  whose raw bytes are hashed and encrypted; QA gate blocks unresolvable refs.
- Analytic discipline: likelihood uses one of exactly 7 ICD 203 terms, stated in
  a separate sentence from confidence; no numeric percentages mixed with
  likelihood; every judgment documents ≥2 competing hypotheses and rejections.
- Review gate: judgments failing adversarial review cannot be rendered into any
  product.
- Sanitizable: `purge --shred` destroys plaintext material while retaining an
  audit tombstone and evidence hashes.

## How to Verify

```bash
# Clone + install
git clone <repo> && cd 1ai-osint && uv sync --group dev

# Run the full ICD 203 cycle (offline, no network or API keys required)
export ONECASE_ROOT=/tmp/cases ONECASE_OUTPUTS=/tmp/outputs
uv run 1ai new-case --subject "target" --pr "Question 1" --pr "Question 2" --id CASE-1
echo "evidence..." > /tmp/ev.txt
uv run 1ai collect CASE-1 --focus PR-01 --file /tmp/ev.txt --module sherlock --outcome found
uv run 1ai resolve CASE-1
uv run 1ai judge CASE-1 --pr PR-01 --hypothesis "H1: ownership"
uv run 1ai review CASE-1
uv run 1ai render CASE-1 --product IA
uv run 1ai purge CASE-1 --shred

# Prove everything is green
uv run ruff check src/ tests/
uv run mypy src/
uv run pytest tests/
```
