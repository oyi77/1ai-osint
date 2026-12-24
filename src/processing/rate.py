"""Admiralty default ratings for OSINT collector tools and sources (Sprint 1).

Every collector or source registers its default reliability (A-F) and
credibility (1-6) per ICD 203 & Admiralty standards. Unknown sources default to (X, X).
"""

from __future__ import annotations

from typing import Tuple

from src.case.schema import InfoCredibility, SourceReliability

# Master map: source or collector prefix -> (reliability, credibility)
_SOURCE_DEFAULTS: dict[str, tuple[SourceReliability, InfoCredibility]] = {
    # Platform verified view / official APIs
    "platform:verified": (SourceReliability.A, InfoCredibility.TWO),
    "hibp": (SourceReliability.A, InfoCredibility.TWO),
    "whois": (SourceReliability.A, InfoCredibility.ONE),
    "cert_transparency": (SourceReliability.A, InfoCredibility.ONE),
    "court_records": (SourceReliability.A, InfoCredibility.ONE),
    "ofac": (SourceReliability.A, InfoCredibility.ONE),
    "wayback": (SourceReliability.A, InfoCredibility.TWO),

    # Username checkers & social reconnaissance
    "username-checker:sherlock": (SourceReliability.B, InfoCredibility.THREE),
    "username-checker:maigret": (SourceReliability.B, InfoCredibility.THREE),
    "username-checker:whatsmyname": (SourceReliability.B, InfoCredibility.THREE),
    "username-checker:holehe": (SourceReliability.B, InfoCredibility.TWO),
    "sherlock": (SourceReliability.B, InfoCredibility.THREE),
    "maigret": (SourceReliability.B, InfoCredibility.THREE),
    "holehe": (SourceReliability.B, InfoCredibility.TWO),
    "people_finder": (SourceReliability.B, InfoCredibility.THREE),
    "keyless_social": (SourceReliability.B, InfoCredibility.THREE),
    "social": (SourceReliability.B, InfoCredibility.THREE),
    "phone_intel": (SourceReliability.A, InfoCredibility.TWO),
    "domain_recon": (SourceReliability.A, InfoCredibility.ONE),
    "crypto": (SourceReliability.A, InfoCredibility.TWO),

    # News / telemetry / intelligence feeds
    "gdelt": (SourceReliability.B, InfoCredibility.THREE),
    "image_reverse": (SourceReliability.B, InfoCredibility.THREE),

    # Breach aggregates (compiled leaks)
    "dehashed": (SourceReliability.B, InfoCredibility.TWO),
    "leakcheck": (SourceReliability.B, InfoCredibility.TWO),
    "snusbase": (SourceReliability.B, InfoCredibility.TWO),
    "snylla": (SourceReliability.B, InfoCredibility.TWO),
    "intelx": (SourceReliability.B, InfoCredibility.TWO),
    "leakosint": (SourceReliability.B, InfoCredibility.TWO),
    "data_leaks": (SourceReliability.B, InfoCredibility.TWO),
    "gitleaks": (SourceReliability.A, InfoCredibility.ONE),

    # Manual input / operator intelligence
    "manual": (SourceReliability.C, InfoCredibility.THREE),
}


def get_source_defaults(source_type: str) -> Tuple[SourceReliability, InfoCredibility]:
    """Return default (reliability, credibility) for a given source type.

    Exact match only per contract (no prefix inheritance). Unknown sources default to (X, X).
    """
    if source_type in _SOURCE_DEFAULTS:
        return _SOURCE_DEFAULTS[source_type]
    return (SourceReliability.X, InfoCredibility.X)
