╔══════════════════════════════════════════════════════════════════╗
║      PRE-SALE HARDENING — MASTER RECEIPT                        ║
╠══════════════════════════════════════════════════════════════════╣
║ A. Crash audit  : PASS (0 unhandled crashes)                   ║
║ B. Noise        : CLEAN                                         ║
║ C. Edge cases   : ALL PASS (13/13)                              ║
║ D. Evidence pack: COMPLETE                                      ║
║ E. Handover     : PASS                                          ║
║ F. Value        : "Ini engine intelijen ICD 203 secara offline ║
║                   yang mengenkripsi bukti dan menghitung        ║
║                   keyakinan analitis secara deterministik       ║
║                   sehingga investigator bisa menghasilkan       ║
║                   produk intelijen akhir yang dapat dipertajam."║
╠══════════════════════════════════════════════════════════════════╣
║ SELLABLE: YES                                                   ║
╚══════════════════════════════════════════════════════════════════╝

Receipts:
- A Crash audit : docs/evidence/curl/ (happy + error paths; clean errors, rc 1/2)
- B Noise       : src/ print/console.log survey — all intended user output, 0 debug leaks
- C Edge cases  : /tmp/edge_matrix.py — 13/13 pass (verified by literal run)
- D Evidence    : docs/evidence/curl/*.txt (6 receipts) + docs/evidence/case-study-icd203-pipeline.md
- E Handover    : README.md ICD 203 pipeline section; .env.example pipeline vars
- F Value       : statement above

Run: make ci → lint + typecheck + test → "CI pipeline passed" (2725 passed, 8 skipped)
