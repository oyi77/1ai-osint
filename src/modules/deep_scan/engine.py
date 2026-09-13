"""Deep Scan Engine — Recursive identity investigation.

Core engine that orchestrates recursive scanning across all modules.
Each finding is parsed for new identifiers, which feed back as inputs
until no new identifiers are discovered.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any

from src.core.config import settings
from src.core.models import Finding, ScanResult, Severity
from src.core.rbac import AccessTier
from src.core.source_registry import can_run_keyless, transport_priority
from src.modules.deep_scan import (
    DeepScanResult,
    Identifier,
    IdentifierType,
)
from src.modules.deep_scan._module_config import (
    MODULE_INPUTS,
    SOURCE_MODULES,
)
from src.modules.deep_scan.deep_scraper import DeepScraperEngine
from src.modules.deep_scan.extractor import (
    _is_valid_nik,
    extract_identifiers,
    extract_usernames_from_profiles,
    username_from_profile_url,
)
from src.modules.deep_scan.free_intel_adapter import (
    list_free_intel_modules,
    run_free_intel_scan,
)
from src.modules.deep_scan.handle_verifier import batch_verify_handles
from src.modules.deep_scan.name_pivots import (
    primary_username_for_name,
    username_candidates_from_name,
)
from src.modules.deep_scan.profiles import fast_module_list, fast_scan_defaults
from src.modules.deep_scan.source_adapter import run_source_scan
from src.modules.deep_scan.vision_correlator import VisionCorrelator

logger = logging.getLogger(__name__)
_MODULE_INPUTS = MODULE_INPUTS
_SOURCE_MODULES = SOURCE_MODULES
_FREE_INTEL_MODULES: set[str] = set(list_free_intel_modules())

from ._engine_init import (  # noqa: E402  (must follow the names it imports back)
    DeepScanEngineMixin,
)
from ._engine_mark_scanned import (  # noqa: E402  (must follow the names it imports back)
    DeepScanEngineMixin3,
)
from ._engine_verify_profiles_phase import (  # noqa: E402  (must follow the names it imports back)
    DeepScanEngineMixin2,
)


class DeepScanEngine(DeepScanEngineMixin, DeepScanEngineMixin2, DeepScanEngineMixin3):
    """Recursive identity investigation engine.

    Takes an initial identifier and recursively discovers all connected
    identifiers across all modules until no new identifiers are found.
    """


__all__ = [
    "AccessTier",
    "Any",
    "Awaitable",
    "Callable",
    "DeepScanEngineMixin",
    "DeepScanEngineMixin2",
    "DeepScanEngineMixin3",
    "DeepScanResult",
    "DeepScraperEngine",
    "Finding",
    "Identifier",
    "IdentifierType",
    "MODULE_INPUTS",
    "SOURCE_MODULES",
    "ScanResult",
    "Severity",
    "VisionCorrelator",
    "_FREE_INTEL_MODULES",
    "_MODULE_INPUTS",
    "_SOURCE_MODULES",
    "_is_valid_nik",
    "asyncio",
    "batch_verify_handles",
    "can_run_keyless",
    "datetime",
    "extract_identifiers",
    "extract_usernames_from_profiles",
    "fast_module_list",
    "fast_scan_defaults",
    "list_free_intel_modules",
    "logger",
    "logging",
    "primary_username_for_name",
    "run_free_intel_scan",
    "run_source_scan",
    "settings",
    "timezone",
    "transport_priority",
    "username_candidates_from_name",
    "username_from_profile_url",
]
