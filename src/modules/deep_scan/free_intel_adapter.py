"""Free Intel adapter — bridges free/open-source modules to deep scan engine.

Converts results from social_dorks_intel, gravatar_intel, wayback_intel
into structured ScanResult objects the engine can consume.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from src.core.compliance import get_compliance, record_audit, source_allows_tier
from src.core.models import Finding, ScanResult, Severity
from src.core.rbac import AccessTier
from src.core.tos_guard import tos_allows

logger = logging.getLogger(__name__)

from ._free_intel_adapter_run_bts_intel import (  # noqa: E402  (must follow the names it imports back)
    _run_bts_intel,
    _run_data_go_id_intel,
    _run_pandi_whois_intel,
    _run_pddikti_intel,
    _run_tech_jobs_intel,
    _run_telegram_check,
    _run_whatsapp_check,
    list_free_intel_modules,
    run_free_intel_scan,
)
from ._free_intel_adapter_run_social_dorks_intel import (  # noqa: E402  (must follow the names it imports back)
    _run_github_intel,
    _run_google_dork_intel,
    _run_gravatar_intel,
    _run_hibp_free,
    _run_social_dorks_intel,
    _run_wayback_intel,
)

_FREE_INTEL_DISPATCH: dict[str, tuple[str, str, Any]] = {
    "social_dorks_intel": (
        "name",
        "social_dorks_intel",
        _run_social_dorks_intel,
    ),
    "gravatar_intel": (
        "email",
        "gravatar_intel",
        _run_gravatar_intel,
    ),
    "wayback_intel": (
        "url",
        "wayback_intel",
        _run_wayback_intel,
    ),
    "github_intel": (
        "github_username",
        "github_intel",
        _run_github_intel,
    ),
    "google_dork_intel": (
        "name",
        "google_dork_intel",
        _run_google_dork_intel,
    ),
    "hibp_free": (
        "email",
        "hibp_free",
        _run_hibp_free,
    ),
    "bts_intel": (
        "phone",
        "bts_intel",
        _run_bts_intel,
    ),
    "pddikti_intel": (
        "name",
        "pddikti_intel",
        _run_pddikti_intel,
    ),
    "pandi_whois_intel": (
        "domain",
        "pandi_whois_intel",
        _run_pandi_whois_intel,
    ),
    "data_go_id_intel": (
        "keyword",
        "data_go_id_intel",
        _run_data_go_id_intel,
    ),
    "tech_jobs_intel": (
        "name",
        "tech_jobs_intel",
        _run_tech_jobs_intel,
    ),
    "whatsapp_check": (
        "phone",
        "whatsapp_check",
        _run_whatsapp_check,
    ),
    "telegram_check": (
        "telegram_username",
        "telegram_check",
        _run_telegram_check,
    ),
}


__all__ = [
    "AccessTier",
    "Any",
    "Finding",
    "ScanResult",
    "Severity",
    "_FREE_INTEL_DISPATCH",
    "_run_bts_intel",
    "_run_data_go_id_intel",
    "_run_github_intel",
    "_run_google_dork_intel",
    "_run_gravatar_intel",
    "_run_hibp_free",
    "_run_pandi_whois_intel",
    "_run_pddikti_intel",
    "_run_social_dorks_intel",
    "_run_tech_jobs_intel",
    "_run_telegram_check",
    "_run_wayback_intel",
    "_run_whatsapp_check",
    "get_compliance",
    "list_free_intel_modules",
    "logger",
    "logging",
    "record_audit",
    "run_free_intel_scan",
    "source_allows_tier",
    "tos_allows",
    "uuid",
]
