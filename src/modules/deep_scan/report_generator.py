"""Intel report generator — transforms DeepScanResult → IntelReport.

Pure function over the result data. Reads raw_data captured at the source
level (url, http_status, snippet) and builds:
  - per-evidence provenance with source reliability rating
  - deterministic confidence breakdown per identifier
  - rule-based risk matrix
  - chronological timeline
  - identity graph (identifier↔platform links)
  - pivot suggestions (what to investigate next)
"""

from __future__ import annotations

import logging
import re
import uuid
from collections import Counter
from typing import Any

from src.modules.deep_scan import IdentifierType
from src.modules.deep_scan.briefing_builder import build_operational_briefing
from src.modules.deep_scan.field_labels import source_blurb, source_display_name
from src.modules.deep_scan.models_report import (
    ConfidenceBreakdown,
    EvidenceItem,
    IdentityEdge,
    IdentityGraph,
    IdentityNode,
    IntelReport,
    PivotSuggestion,
    RiskAssessment,
    RiskFactor,
    RiskLevel,
    SourceIntelBlock,
    TimelineEntry,
    rate_source,
)

logger = logging.getLogger(__name__)
_RISK_RULES: list[tuple[str, str, str, float, RiskLevel]] = [
    # (rule_id, condition_check_fn_name, description, weight, level_if_triggered)
    (
        "nik_plus_name_plus_phone",
        "_has_nik_name_phone",
        "NIK + name + phone combined (full PII exposure)",
        0.7,
        RiskLevel.CRITICAL,
    ),
    (
        "nik_present",
        "_has_nik",
        "Indonesian NIK (national ID) found",
        0.5,
        RiskLevel.HIGH,
    ),
    (
        "crypto_mixer",
        "_has_mixer_tagged_crypto",
        "Crypto address tagged as mixer (sanctioned risk)",
        0.9,
        RiskLevel.CRITICAL,
    ),
    (
        "seed_phrase_leak",
        "_has_seed_phrase",
        "Seed phrase / private key exposed",
        1.0,
        RiskLevel.CRITICAL,
    ),
    (
        "password_leak",
        "_has_password",
        "Plaintext password discovered",
        0.8,
        RiskLevel.CRITICAL,
    ),
    (
        "multi_platform_corroboration",
        "_has_3plus_platforms",
        "Username confirmed on 3+ platforms (high visibility)",
        0.3,
        RiskLevel.MEDIUM,
    ),
    ("phone_present", "_has_phone", "Phone number exposed", 0.3, RiskLevel.MEDIUM),
    ("email_present", "_has_email", "Email exposed", 0.2, RiskLevel.LOW),
    (
        "nik_plus_address_plus_phone",
        "_has_nik_address_phone",
        "NIK + address + phone (full KYC exposure)",
        0.8,
        RiskLevel.CRITICAL,
    ),
    (
        "multi_breach_credentials",
        "_has_multi_breach_password",
        "Password found in 2+ breaches",
        0.9,
        RiskLevel.CRITICAL,
    ),
    (
        "password_plus_email",
        "_has_password_email",
        "Password + email combo leaked",
        0.8,
        RiskLevel.CRITICAL,
    ),
    (
        "dob_plus_nik",
        "_has_dob_nik",
        "Date of birth + NIK (identity theft risk)",
        0.6,
        RiskLevel.HIGH,
    ),
    (
        "crypto_key_leak",
        "_has_crypto_key",
        "Crypto private key or seed phrase in raw data",
        0.9,
        RiskLevel.CRITICAL,
    ),
]

from ._report_generator_build_timeline import (  # noqa: E402  (must follow the names it imports back)
    _build_correlation,
    _build_graph,
    _build_timeline,
    _collect_warnings,
    _guess_email,
    _suggest_pivots,
    _summarize,
    generate_intel_report,
    generate_intel_report_with_ai,
)
from ._report_generator_run_phase5_analysis import (  # noqa: E402  (must follow the names it imports back)
    _assess_risk,
    _build_platform_url,
    _build_source_blocks,
    _compute_confidence,
    _extract_evidence,
    _has_3plus_platforms,
    _has_crypto_key,
    _has_dob_nik,
    _has_email,
    _has_mixer_tagged_crypto,
    _has_multi_breach_password,
    _has_nik,
    _has_nik_address_phone,
    _has_nik_name_phone,
    _has_password,
    _has_password_email,
    _has_phone,
    _has_seed_phrase,
    _run_phase5_analysis,
    _slugify,
)

__all__ = [
    "Any",
    "ConfidenceBreakdown",
    "Counter",
    "EvidenceItem",
    "IdentifierType",
    "IdentityEdge",
    "IdentityGraph",
    "IdentityNode",
    "IntelReport",
    "PivotSuggestion",
    "RiskAssessment",
    "RiskFactor",
    "RiskLevel",
    "SourceIntelBlock",
    "TimelineEntry",
    "_RISK_RULES",
    "_assess_risk",
    "_build_correlation",
    "_build_graph",
    "_build_platform_url",
    "_build_source_blocks",
    "_build_timeline",
    "_collect_warnings",
    "_compute_confidence",
    "_extract_evidence",
    "_guess_email",
    "_has_3plus_platforms",
    "_has_crypto_key",
    "_has_dob_nik",
    "_has_email",
    "_has_mixer_tagged_crypto",
    "_has_multi_breach_password",
    "_has_nik",
    "_has_nik_address_phone",
    "_has_nik_name_phone",
    "_has_password",
    "_has_password_email",
    "_has_phone",
    "_has_seed_phrase",
    "_run_phase5_analysis",
    "_slugify",
    "_suggest_pivots",
    "_summarize",
    "build_operational_briefing",
    "generate_intel_report",
    "generate_intel_report_with_ai",
    "logger",
    "logging",
    "rate_source",
    "re",
    "source_blurb",
    "source_display_name",
    "uuid",
]
