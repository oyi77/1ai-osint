"""Attribute contract for the DeepScanEngine mixin split.

The engine was carved into verbatim sibling mixins (``_engine_init``,
``_engine_mark_scanned``, ``_engine_verify_profiles_phase``). Each chunk only
sees its own class, so mypy cannot resolve instance attributes or methods that
another chunk defines. This declares the shared surface so the chunks typecheck
without hand-copied casts. Runtime behaviour is unchanged: nothing here is
instantiated, and every mixin overrides the stubs it actually implements.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from src.modules.deep_scan import DeepScanResult, Identifier


class DeepScanEngineAttrs:
    """Shared attribute/method surface across the DeepScanEngine mixins."""

    # --- attributes set in _engine_init.DeepScanEngineMixin.__init__
    max_iterations: int
    max_identifiers: int
    timeout_per_module: float
    modules: set[str]
    fast: bool
    max_concurrency: int
    max_pivot_handles: int
    budget: float
    max_targets_per_iteration: int
    requester_tier: Any
    no_api: bool
    _sem: asyncio.Semaphore
    _scanned_pairs: set[tuple[str, str]]

    # --- methods implemented by a sibling chunk
    def _mark_scanned(self, mod_name: str, target: str) -> None:
        raise NotImplementedError
    @staticmethod
    def _dedup_findings(result: DeepScanResult) -> None:
        raise NotImplementedError
    def _initial_targets(self, target: str, result: DeepScanResult) -> set[str]:
        raise NotImplementedError
    def _cap_targets(self, targets: set[str]) -> set[str]:
        raise NotImplementedError
    @staticmethod
    def _detect_identifier(value: str, source: str) -> Optional[Identifier]:
        raise NotImplementedError
    def _get_new_targets(self, result: DeepScanResult, seen: set[str]) -> set[str]:
        raise NotImplementedError
    def _filter_targets_for_module(
        self, mod_name: str, targets: set[str], result: DeepScanResult
    ) -> set[str]:
        raise NotImplementedError
    def _add_identifier(self, result: DeepScanResult, ident: Identifier) -> None:
        raise NotImplementedError
    def _get_active_modules(self) -> list[str]:
        raise NotImplementedError
    def _should_scan(self, mod_name: str, target: str) -> bool:
        raise NotImplementedError
    def _run_zkit_correlation(self, result: DeepScanResult) -> Any | None:
        raise NotImplementedError
    async def _run_iteration(self, result: DeepScanResult, targets: set[str]) -> None:
        raise NotImplementedError
    async def _verify_profiles_phase(self, target: str, result: DeepScanResult) -> None:
        raise NotImplementedError
    async def _scan_impl(
        self, target: str, result: DeepScanResult, started_at: Any
    ) -> DeepScanResult:
        raise NotImplementedError


__all__ = ["DeepScanEngineAttrs"]
