# Report QA Gate

Validates rendered 1ai-osint intelligence products against analytic
standards modeled on FBI Directorate of Intelligence practice and
ICD 203 (estimative language, likelihood/confidence separation,
sourcing, alternatives, gaps) plus structural integrity
(evidence resolution, tear lines, no unfilled placeholders).

## Run
    python src/reports/qa/validate.py \
      --report reports/CASE-2024-0001-IA-1.md \
      --vault cases/CASE-2024-0001/evidence \
      --json reports/CASE-2024-0001-IA-1.qa.json

## CI wiring (GitHub Actions)
    - name: QA gate on intelligence products
      run: |
        for r in reports/*.md; do
          python src/reports/qa/validate.py --report "$r" \
            --vault "$(basename "${r%%-IA*}")" || exit 1
        done

## Optional LLM semantic review
Set QA_LLM_HOOK to a command that reads the report on stdin and
exits non-zero with JSON findings on flaws regex can't catch
(e.g. misleading framing, buried caveats, circular sourcing).
Recommended model behavior: prompt it with _shared_standard.md.

## Known limits (deliberate)
- Sentence-level heuristics — borderline phrasings may pass/fail;
  the LLM hook (or human reviewer pre-release) is the second line.
- `evidence_refs_resolve` requires the vault's metadata.json UIDs
  to match the [EV-xxxx] refs used in the report exactly.
