# Collector Selection Standards (OSINT Expansion)

Collectors are evaluated against jivoi/awesome-osint (~1,400 curated tools)
using a selection gate — not indiscriminate addition.

## Selection criteria

A candidate collector must:

1. **Map to a Requirement type (PR):** identity/username, email/phone breach,
   person/records (court, sanctions, corporate registry), domain/infrastructure
   (whois, cert transparency, Wayback, Shodan/Censys-class), geospatial,
   image/video, news/monitoring, crypto, platform-specific.
2. **Be self-hostable or API-accessible** — not scraping-only.
3. **Be actively maintained** (< 2 years since last release).
4. **Have a permissive license.**
5. **Accept API key via env var** — never hardcoded.
6. **Register its own `SOURCE_DEFAULTS` entry**, starting at (X, X). A related
   source does not inherit a neighbor's rating.

## First evaluation wave

- Blackbird (4th sweeper alongside sherlock/whatsmyname/maigret)
- CheckLeaked / HIBP-family (breach)
- Court / sanctions / corporate registry
- whois-history / crt.sh / Wayback / Shodan-class
- GDELT / news APIs
- Crypto wallet-linkage (when an address surfaces from entity resolution)
- Real-time family monitors (e.g. github_monitor) as scheduled watchers that
  emit EVIDENCE into the vault, not just notifications

## Adapter contract

Each adapter returns `{source_type, content, url, data_date, notes, method}`
with `source_type` in `family:tool` form. Negative results are recorded as
evidence (collect_negatives). Integration tests use mocks — no live hits in CI.
Every adapter docstring credits awesome-osint.

New collectors begin at reliability `X` / credibility `X`. A policy owner must
register a specific source type in `src/processing/rate.py::_SOURCE_DEFAULTS`.
