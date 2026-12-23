"""Methods carved verbatim out of ``src/modules/deep_scan/engine.py``."""

from __future__ import annotations

from . import engine as _facade
from ._engine_attrs import DeepScanEngineAttrs
from .engine import (
    AccessTier,
    Any,
    DeepScanResult,
    datetime,
)


class DeepScanEngineMixin(DeepScanEngineAttrs):
    def __init__(
        self,
        max_iterations: int | None = None,
        max_identifiers: int = 500,
        timeout_per_module: float | None = None,
        modules: list[str] | None = None,
        *,
        fast: bool = False,
        max_concurrency: int = 24,
        max_pivot_handles: int = 5,
        budget: float = 5.0,
        max_targets_per_iteration: int = 25,
        profile_config: Any = None,
        requester_tier: AccessTier = AccessTier.ADMIN,
        no_api: bool | None = None,
    ):
        if profile_config is not None:
            # Profile supplies the defaults; explicit caller values are honored
            # but capped at the profile limit (so `--max-iterations 0` can seed-only).
            max_iterations = (
                profile_config.max_iterations
                if max_iterations is None
                else min(max_iterations, profile_config.max_iterations)
            )
            timeout_per_module = (
                profile_config.timeout_per_module
                if timeout_per_module is None
                else min(timeout_per_module, profile_config.timeout_per_module)
            )
            max_identifiers = profile_config.max_identifiers
            max_pivot_handles = profile_config.max_pivot_handles
            max_targets_per_iteration = profile_config.max_targets_per_iteration
            max_concurrency = profile_config.max_concurrency
            fast = profile_config.fast_mode
            modules = list(profile_config.modules)
        elif fast:
            defaults = _facade.fast_scan_defaults()
            max_iterations = (
                int(defaults["max_iterations"])
                if max_iterations is None
                else min(max_iterations, int(defaults["max_iterations"]))
            )
            timeout_per_module = (
                float(defaults["timeout_per_module"])
                if timeout_per_module is None
                else min(timeout_per_module, float(defaults["timeout_per_module"]))
            )
            max_identifiers = min(max_identifiers, int(defaults["max_identifiers"]))
            max_pivot_handles = int(defaults["max_pivot_handles"])
            max_targets_per_iteration = int(defaults["max_targets_per_iteration"])
            max_concurrency = int(defaults["max_concurrency"])
            if modules is None:
                modules = _facade.fast_module_list()

        # No profile and no fast path: fall back to plain defaults.
        self.max_iterations = max_iterations if max_iterations is not None else 10
        self.max_identifiers = max_identifiers
        self.timeout_per_module = timeout_per_module if timeout_per_module is not None else 60.0
        self.modules = set(modules) if modules else set(_facade._MODULE_INPUTS.keys())
        self.fast = fast
        self.max_concurrency = max_concurrency
        self.max_pivot_handles = max_pivot_handles
        self.budget = budget
        self.max_targets_per_iteration = max_targets_per_iteration
        self.requester_tier = requester_tier
        self.no_api = _facade.settings.no_api if no_api is None else no_api
        self._sem = _facade.asyncio.Semaphore(max_concurrency)
        self._scanned_pairs: set[tuple[str, str]] = set()

    async def scan(self, target: str) -> DeepScanResult:
        """Run a deep scan on a target identifier."""
        # Fire the on_scan_start hook (error-isolated: a failing plugin never
        # aborts the scan itself).
        try:
            from src.plugin import get_dispatcher

            await get_dispatcher().dispatch(
                "on_scan_start",
                target=target,
                module="deep_scan",
            )
        except Exception as exc:  # pragma: no cover - defensive only
            _facade.logger.warning("Plugin hook on_scan_start failed: %s", exc)

        started_at = _facade.datetime.now(_facade.timezone.utc)
        result = _facade.DeepScanResult(
            target=target,
            started_at=started_at,
            max_iterations=self.max_iterations,
        )

        try:
            return await self._scan_impl(target, result, started_at)
        except Exception as exc:
            _facade.logger.exception("Deep scan failed for %s", target)
            result.errors.append(f"deep_scan: {exc}")
            result.completed_at = _facade.datetime.now(_facade.timezone.utc)
            # Fire the on_error hook — plugins may record or alert on failure.
            try:
                from src.plugin import get_dispatcher

                await get_dispatcher().dispatch(
                    "on_error",
                    error=exc,
                    context={"target": target, "module": "deep_scan"},
                )
            except Exception as hook_exc:  # pragma: no cover - defensive only
                _facade.logger.warning("Plugin hook on_error failed: %s", hook_exc)
            return result

    async def _scan_impl(
        self,
        target: str,
        result: DeepScanResult,
        started_at: datetime,
    ) -> DeepScanResult:
        """Inner scan body — hook-free so plugins can't corrupt the flow."""

        # Detect initial identifier type
        initial = self._detect_identifier(target, "input")
        if initial:
            result.identifiers.append(initial)
            if initial.id_type == _facade.IdentifierType.NAME:
                pivots = _facade.username_candidates_from_name(target)[: self.max_pivot_handles]

                # Verify handle existence before trusting name-permuted handles.
                # This prevents the misattribution bug where a handle derived from
                # a name (e.g. "izzuddinfikri" from "Fikri Izzuddin") gets scanned
                # even though it belongs to a different person.
                _unverified: set[str] = set()
                try:
                    handle_handles = [h for h, _ in pivots]
                    _verifications = await _facade.batch_verify_handles(handle_handles)
                    for h, _ in pivots:
                        v = _verifications.get(h)
                        if v and v.overall_confidence < 0.3:
                            _unverified.add(h)
                except Exception as exc:
                    _facade.logger.debug("Handle verification skipped (non-fatal): %s", exc)

                for handle, confidence in pivots:
                    # Reduce confidence for handles that don't exist on any
                    # platform — they won't pass _initial_targets (>= 0.65)
                    if handle in _unverified:
                        confidence = 0.1
                    self._add_identifier(
                        result,
                        _facade.Identifier(
                            value=handle,
                            id_type=_facade.IdentifierType.USERNAME,
                            source="name_pivot",
                            confidence=confidence,
                        ),
                    )

        # Phase 1: scan raw target plus name-derived username pivots
        initial_targets = self._cap_targets(
            self._initial_targets(target, result),
        )

        _facade.logger.info("Deep scan starting: %s (%d initial targets)", target, len(initial_targets))
        await self._run_iteration(result, initial_targets)

        # Phase 2: Recursive scanning with discovered identifiers
        seen_targets: set[str] = {target.lower()}
        for iteration in range(1, self.max_iterations):
            if len(result.identifiers) >= self.max_identifiers:
                _facade.logger.info("Max identifiers reached (%d)", self.max_identifiers)
                break

            # Collect new identifiers to scan
            new_targets = self._cap_targets(self._get_new_targets(result, seen_targets))
            if not new_targets:
                _facade.logger.info("No new identifiers found at iteration %d — stopping", iteration)
                break

            _facade.logger.info("Iteration %d: scanning %d new identifiers", iteration, len(new_targets))
            result.iterations = iteration
            await self._run_iteration(result, new_targets)
            seen_targets.update(t.lower() for t in new_targets)

        result.completed_at = _facade.datetime.now(_facade.timezone.utc)

        # Phase 3: External Tool Intelligence
        await self._run_external_tools_phase(target, result)

        # Phase 4: Profile Scraping & Vision Correlation
        await self._verify_profiles_phase(target, result)

        # Phase 5: AI snippet enrichment — structured dossier from dork snippets
        try:
            await self._run_ai_enrichment(result, target)
        except Exception as exc:
            _facade.logger.warning("AI enrichment failed: %s", exc)
            result.errors.append(f"ai_enricher: {exc}")

        # ZKIT cross-module correlation
        try:
            result.zkit_result = self._run_zkit_correlation(result)
        except Exception as exc:
            _facade.logger.warning("ZKIT correlation failed: %s", exc)
            result.errors.append(f"zkit_correlation: {exc}")

        _facade.logger.info(
            "Deep scan complete: %d identifiers, %d findings, %d iterations, %.1fs",
            result.identifier_count,
            result.finding_count,
            result.iterations,
            result.duration_sec,
        )

        self._dedup_findings(result)

        # Fire the on_scan_end hook (error-isolated). Plugins may observe the
        # final result; the scan outcome is unaffected.
        try:
            from src.plugin import get_dispatcher

            await get_dispatcher().dispatch("on_scan_end", result=result)
        except Exception as exc:  # pragma: no cover - defensive only
            _facade.logger.warning("Plugin hook on_scan_end failed: %s", exc)

        return result

    async def _run_ai_enrichment(self, result: DeepScanResult, target: str) -> None:
        """Phase 5: synthesize a structured dossier from search snippets.

        Collects snippets from free-intel dork findings (raw_data["snippet"] or
        raw_data["snippets"]), then runs the AI extractor once over them. A
        non-empty dossier is attached as an ``ai_enricher`` finding so it
        surfaces in the final report. Skipped entirely when the extractor is
        unavailable (no OPENAI_API_KEY / OMNIROUTE_API_KEY) or yields nothing.
        """
        snippets: list[str] = []
        for finding in result.findings:
            raw = finding.raw_data or {}
            for key in ("snippet", "snippets"):
                value = raw.get(key)
                if isinstance(value, str):
                    snippets.append(value)
                elif isinstance(value, list):
                    snippets.extend(s for s in value if isinstance(s, str))
        if not snippets:
            return

        from src.modules.free_intel.ai_enricher import AIExtractor

        extractor = AIExtractor()
        if not extractor.is_available():
            _facade.logger.debug("ai_enricher skipped: no API key configured")
            return

        dossier = await _facade.asyncio.wait_for(
            extractor.extract_from_snippets(target, snippets[:40]),
            timeout=60,
        )
        if not dossier:
            return
        serialized = dossier.model_dump(exclude_defaults=True)
        if not serialized:
            _facade.logger.debug("ai_enricher skipped: empty dossier")
            return

        result.findings.append(
            _facade.Finding(
                id=f"find-ai_enricher-{len(result.findings) + 1}",
                module="ai_enricher",
                title=f"AI dossier for {target}",
                description=(f"Structured profile synthesized from search snippets ({len(snippets)} snippets)"),
                severity=_facade.Severity.INFO,
                raw_data={
                    "dossier": serialized,
                    "snippet_count": len(snippets),
                    "target": target,
                },
                confidence=0.6,
                tags=["ai", "enrichment", "dossier"],
            )
        )

    async def _run_external_tools_phase(self, target: str, result: DeepScanResult) -> None:
        """Phase 3: Run external OSINT tools (Sherlock, theHarvester, etc.) on discovered usernames and domains.

        Collects unique usernames and domains from the scan results so far,
        then dispatches external CLI-based intelligence tools to gather
        additional cross-platform profile and domain information.
        """
        from src.modules.vendor.external_tools import ExternalToolIntel

        ext_intel = ExternalToolIntel()

        # Extract unique usernames and domains discovered during iterations
        usernames = list({i.value for i in result.identifiers if i.id_type == _facade.IdentifierType.USERNAME})

        # If no usernames were found directly, pivot the target name
        init_ident = self._detect_identifier(target, "init")
        if not usernames and init_ident is not None and init_ident.id_type == _facade.IdentifierType.NAME:
            p_uname = _facade.primary_username_for_name(target)
            if p_uname:
                usernames.append(p_uname)

        usernames = usernames[:3]  # Limit to 3 max
        domains = list({i.value for i in result.identifiers if i.id_type == _facade.IdentifierType.DOMAIN})[
            :2
        ]  # Limit to 2 max

        ext_tasks = []
        for uname in usernames:
            ext_tasks.append(ext_intel.scan_username(uname))
        for dom in domains:
            ext_tasks.append(ext_intel.scan_domain(dom))

        if ext_tasks:
            _facade.logger.info(
                "Executing Phase 3: %d External CLI Tasks (Sherlock/theHarvester)...",
                len(ext_tasks),
            )
            ext_results = await _facade.asyncio.gather(*ext_tasks, return_exceptions=True)
            for res in ext_results:
                if isinstance(res, _facade.ScanResult):
                    result.scan_results.append(res)
                    result.findings.extend(res.findings)
                elif isinstance(res, Exception):
                    _facade.logger.warning("External tool phase error: %s", res)
