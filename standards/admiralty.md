# Admiralty Source and Information Ratings

Every captured evidence item has two independent ratings at capture time.

## Source reliability

| Code | Meaning |
|---|---|
| A | Completely reliable |
| B | Usually reliable |
| C | Fairly reliable |
| D | Not usually reliable |
| E | Unreliable |
| F | Reliability cannot be judged |
| X | Source not yet rated by policy |

## Information credibility

| Code | Meaning |
|---|---|
| 1 | Confirmed by independent sources |
| 2 | Probably true |
| 3 | Possibly true |
| 4 | Doubtful |
| 5 | Improbable |
| 6 | Credibility cannot be judged |
| X | Information not yet rated by policy |

A `B2` item means a usually reliable source whose information is probably true. It is not a probability value.

## Corroboration

The vault promotes both items to credibility `1` only when they describe the same declared fact and come from independent provenance. Repeated content from the same source, an archive of that source, or a derivative aggregator is not independent corroboration.

New collectors begin `X/X`. A policy owner must register a specific source type in `SOURCE_DEFAULTS`; a related source does not inherit a neighbor's rating.