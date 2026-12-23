# ICD 203 Estimative Language Standards

ICD 203 restricts likelihood expressions to exactly seven terms. This engine
enforces the restriction in code, not by convention.

## Approved likelihood terms (exactly seven)

| Term | Meaning |
|---|---|
| remote | Negligible chance |
| highly unlikely | Very small chance |
| unlikely | Small chance |
| roughly even chance | About as likely as not |
| likely | Better than even |
| very likely | Strong chance |
| almost certain | Near-certain |

## Rules enforced

1. **One likelihood term per judgment.** A judgment carries exactly one term
   from this list; no synonyms, no hedges, no mixed terms.
2. **No numeric percentages with likelihood.** A likelihood term and a
   percentage value must never appear in the same sentence (ICD203-003).
3. **Likelihood and confidence in separate sentences.** Likelihood describes
   chance; confidence describes evidentiary quality. They are always stated
   in separate sentences (ICD203-002).
4. **Likelihood is computed, not chosen.** The engine derives likelihood from
   the ACH margin (winner minus nearest runner-up): margin 0 → roughly even
   chance, 1 → likely, 2 → very likely, ≥3 → almost certain. The LLM may
   propose reasoning but cannot set the final likelihood term.

This engine does not claim US Intelligence Community certification.
