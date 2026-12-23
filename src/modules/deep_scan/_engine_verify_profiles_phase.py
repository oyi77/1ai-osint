"""Methods carved verbatim out of ``src/modules/deep_scan/engine.py``."""

from __future__ import annotations

from . import engine as _facade
from ._engine_attrs import DeepScanEngineAttrs
from .engine import (
    Any,
    Awaitable,
    Callable,
    DeepScanResult,
    Identifier,
    ScanResult,
)


class DeepScanEngineMixin2(DeepScanEngineAttrs):
    async def _verify_profiles_phase(self, target: str, result: DeepScanResult) -> None:
        """Phase 4: Scrape social profiles and run vision-based correlation to verify identity.

        Filters social OSINT findings for high-value platforms, scrapes each
        profile for bio and picture content, then uses the VisionCorrelator to
        cross-check against the target name. Unverified or duplicate profiles
        are filtered out from the final findings list.
        """
        social_findings = [
            f
            for f in result.findings
            if f.module == "social_osint" and f.raw_data and f.raw_data.get("type") == "social_account"
        ]
        if not social_findings:
            return

        _facade.logger.info(
            "Executing Phase 4: Scraping and correlating %d social profiles...",
            len(social_findings),
        )
        scraper = _facade.DeepScraperEngine(cache_dir=str(_facade.settings.cache_path))
        correlator = _facade.VisionCorrelator()

        high_value_platforms = {
            "linkedin",
            "medium",
            "linktree",
            "strava",
            "github",
            "gitlab",
            "instagram",
            "tiktok",
        }
        to_verify = [f for f in social_findings if f.raw_data and f.raw_data.get("platform") in high_value_platforms][
            :5
        ]

        async def verify_finding(finding) -> None:
            url = finding.raw_data.get("url")
            if not url:
                return
            try:
                scraped = await scraper.scrape_profile(url)
                if scraped:
                    finding.raw_data["bio"] = scraped.get("text_content", "")[:500]
                    finding.raw_data["profile_picture"] = scraped.get("profile_picture_url", "")

                    target_profile = {"text_content": f"Full Name: {target}"}
                    confidence = await correlator.correlate_profiles(target_profile, scraped)
                    finding.raw_data["correlation_confidence"] = confidence
                    finding.raw_data["verified"] = confidence >= 0.5
                    _facade.logger.info(
                        "Profile %s correlation confidence: %.2f (verified=%s)",
                        url,
                        confidence,
                        finding.raw_data["verified"],
                    )
                else:
                    finding.raw_data["verified"] = False
                    finding.raw_data["correlation_confidence"] = 0.0
            except Exception as e:
                _facade.logger.debug("Failed to scrape/correlate profile %s: %s", url, e)
                finding.raw_data["verified"] = False
                finding.raw_data["correlation_confidence"] = 0.0

        if to_verify:
            await _facade.asyncio.gather(*[verify_finding(f) for f in to_verify], return_exceptions=True)

        # Filter out unverified profiles to ensure we only report confirmed identities
        # Also deduplicate by URL to avoid showing the same profile multiple times
        verified_findings = []
        seen_urls = set()

        for f in result.findings:
            raw_data = f.raw_data or {}
            # If it went through verification and failed, drop it
            if "verified" in raw_data and not raw_data["verified"]:
                continue

            # Deduplicate social profiles by URL
            url = raw_data.get("url")
            if url:
                if url in seen_urls:
                    continue
                seen_urls.add(url)

            verified_findings.append(f)

        result.findings = verified_findings

    def _run_zkit_correlation(self, result: DeepScanResult) -> Any | None:
        """Run ZKIT identity correlation on all collected scan results."""
        if not result.scan_results:
            return None
        from src.modules.identity_tracking.correlation import CrossModuleCorrelator
        from src.modules.identity_tracking.zkit_engine import ZKITEngine

        salt = ZKITEngine.new_salt()
        correlator = CrossModuleCorrelator(salt=salt)
        module_results = {sr.module: sr for sr in result.scan_results if sr.module}
        if not module_results:
            return None
        correlator.ingest_scan_results(module_results)
        return correlator.correlate()

    async def _run_iteration(self, result: DeepScanResult, targets: set[str]) -> None:
        """Run one iteration of scanning across all modules."""
        from src.cli.helpers import get_module as _get_module

        modules = self._get_active_modules()
        tasks = []

        for mod_name in modules:
            if mod_name in _facade._SOURCE_MODULES:
                # Source adapter path
                from src.modules.sources import discover_sources

                all_sources = discover_sources()
                source_cls = all_sources.get(mod_name)
                if source_cls:
                    source_inst = source_cls()
                    relevant_targets = self._filter_targets_for_module(mod_name, targets, result)
                    for target in relevant_targets:
                        if self._should_scan(mod_name, target):
                            tasks.append(self._scan_source_adapter(mod_name, source_inst, target, result))
                continue

            if mod_name in _facade._FREE_INTEL_MODULES:
                # Free intel adapter path

                relevant_targets = self._filter_targets_for_module(mod_name, targets, result)
                if not relevant_targets:
                    continue

                for target in relevant_targets:
                    if self._should_scan(mod_name, target):
                        tasks.append(self._scan_free_intel_module(mod_name, target, result))
                continue

            mod = _get_module(mod_name)
            if not mod:
                continue

            # Filter targets relevant to this module
            relevant_targets = self._filter_targets_for_module(mod_name, targets, result)
            if not relevant_targets:
                continue

            for target in relevant_targets:
                if self._should_scan(mod_name, target):
                    tasks.append(self._scan_module(mod_name, mod, target, result))

        if tasks:
            await _facade.asyncio.gather(*tasks, return_exceptions=True)

        # Extract new identifiers from all findings
        for finding in result.findings:
            raw = finding.raw_data or {}
            text = str(raw)
            new_ids = _facade.extract_identifiers(text, finding.module)
            for nid in new_ids:
                self._add_identifier(result, nid)

        # Extract usernames from social media profiles
        profile_ids = _facade.extract_usernames_from_profiles(result.findings)
        for pid in profile_ids:
            self._add_identifier(result, pid)

    async def _run_module_scan(
        self,
        scan_factory: Callable[[], Awaitable[ScanResult | None]],
        error_prefix: str,
        mod_name: str,
        target: str,
        result: DeepScanResult,
        *,
        retry_none: bool = True,
    ) -> None:
        """Run a module scan through a common sem/timeout/retry/error pattern.

        ``scan_factory`` returns a fresh coroutine per attempt so retries are
        possible. Transient failures (timeout, connection errors, HTTP 429) and None
        results retry up to 3 times with exponential backoff; a pair
        that still fails is dropped and marked so it is not re-proposed in
        later iterations. Permanent failures are logged, recorded and marked
        once.

        ``retry_none`` controls whether a ``None`` result is treated as a
        transient failure to retry or as a definitive empty answer. Source
        adapters and free-intel modules already return None as a stable
        terminal state (their adapters decide what counts as empty), so they
        pass ``retry_none=False`` — an empty result is recorded and the pair
        is never re-proposed, without polluting the error list.
        """

        def _is_transient(exc: BaseException) -> bool:
            if isinstance(exc, (_facade.asyncio.TimeoutError, ConnectionError, TimeoutError)):
                return True
            # HTTP 429 (rate limit) is transient by nature — docstring below.
            return getattr(exc, "status", None) == 429

        for attempt in range(1, 4):
            try:
                async with self._sem:
                    scan_result = await _facade.asyncio.wait_for(
                        scan_factory(),
                        timeout=self.timeout_per_module,
                    )
                if scan_result is None:
                    if not retry_none:
                        # Definitive empty — mark once so later iterations do
                        # not re-propose the pair; no error is recorded.
                        _facade.logger.debug("Module %s on %s returned empty (definitive)", error_prefix, target)
                        self._mark_scanned(mod_name, target)
                        return
                    if attempt < 3:
                        _facade.logger.warning(
                            "No result for %s on %s (attempt %d/3)",
                            error_prefix,
                            target,
                            attempt,
                        )
                        await _facade.asyncio.sleep(2 ** (attempt - 1))
                        continue
                    _facade.logger.warning(
                        "Module %s on %s returned no result after 3 attempts",
                        error_prefix,
                        target,
                    )
                    result.errors.append(f"{error_prefix}({target}): no result after 3 attempts")
                    self._mark_scanned(mod_name, target)
                    return
                if isinstance(scan_result, _facade.ScanResult):
                    result.scan_results.append(scan_result)
                    for finding in scan_result.findings:
                        result.findings.append(finding)
                self._mark_scanned(mod_name, target)
                return
            except Exception as exc:
                if _is_transient(exc):
                    if attempt < 3:
                        _facade.logger.warning(
                            "Transient failure for %s on %s (attempt %d/3): %s",
                            error_prefix,
                            target,
                            attempt,
                            exc,
                        )
                        await _facade.asyncio.sleep(2 ** (attempt - 1))
                        continue
                    # Ran out of retries — drop the pair and mark it so
                    # seen-targets/new-target discovery don't re-propose it.
                    _facade.logger.warning(
                        "Module %s on %s failed after 3 attempts: %s",
                        error_prefix,
                        target,
                        exc,
                    )
                    if isinstance(exc, _facade.asyncio.TimeoutError):
                        result.errors.append(f"{error_prefix}({target}): timeout after 3 attempts")
                    else:
                        result.errors.append(f"{error_prefix}({target}): {exc}")
                    self._mark_scanned(mod_name, target)
                    return
                # Permanent failure — record once and mark so we don't loop.
                _facade.logger.warning("Module %s failed permanently for %s: %s", error_prefix, target, exc)
                result.errors.append(f"{error_prefix}({target}): {exc}")
                self._mark_scanned(mod_name, target)
                return

    async def _scan_module(
        self,
        mod_name: str,
        mod: Any,
        target: str,
        result: DeepScanResult,
    ) -> None:
        """Run a single module scan."""
        scan_kwargs: dict[str, _facade.Any] = {}
        if mod_name == "people_finder":
            scan_kwargs["timeout"] = int(self.timeout_per_module)
        await self._run_module_scan(
            lambda: mod.scan(target, **scan_kwargs),
            mod_name,
            mod_name,
            target,
            result,
        )

    async def _scan_source_adapter(
        self,
        source_name: str,
        source_inst: Any,
        target: str,
        result: DeepScanResult,
    ) -> None:
        """Run a breach/leak source via the source adapter."""
        await self._run_module_scan(
            lambda: _facade.run_source_scan(
                source_name,
                target,
                source_inst,
                requester="deep_scan_engine",
                requester_tier=self.requester_tier,
            ),
            f"source_{source_name}",
            source_name,
            target,
            result,
            retry_none=False,
        )

    async def _scan_free_intel_module(
        self,
        mod_name: str,
        target: str,
        result: DeepScanResult,
    ) -> None:
        """Run a free intel module via the free_intel_adapter."""
        await self._run_module_scan(
            lambda: _facade.run_free_intel_scan(
                mod_name, target, requester="deep_scan_engine", requester_tier=self.requester_tier
            ),
            f"free_{mod_name}",
            mod_name,
            target,
            result,
            retry_none=False,
        )

    def _get_new_targets(self, result: DeepScanResult, seen: set[str]) -> set[str]:
        """Extract new targets from discovered identifiers."""
        targets: set[str] = set()
        for ident in result.identifiers:
            if ident.confidence < 0.3:
                continue
            value = ident.value.strip()
            if ident.id_type == _facade.IdentifierType.SOCIAL_PROFILE and "://" in value:
                parsed = _facade.username_from_profile_url(value)
                if parsed:
                    value = parsed
                else:
                    continue
            if value.lower().startswith(("http://", "https://")):
                continue
            if value.lower() in seen:
                continue
            targets.add(value)
        return targets

    def _filter_targets_for_module(
        self,
        mod_name: str,
        targets: set[str],
        result: DeepScanResult,
    ) -> set[str]:
        """Filter targets to only those relevant to a module."""
        accepted_types = _facade._MODULE_INPUTS.get(mod_name, set())
        if not accepted_types:
            # Module not in mapping — pass all targets
            return targets

        filtered: set[str] = set()
        for target in targets:
            # Find the identifier for this target
            for ident in result.identifiers:
                if ident.value == target and ident.id_type in accepted_types:
                    filtered.add(target)
                    break
            else:
                # Target not in identifiers — try to detect type
                detected = self._detect_identifier(target, "filter")
                if detected and detected.id_type in accepted_types:
                    filtered.add(target)

        return filtered

    def _add_identifier(self, result: DeepScanResult, ident: Identifier) -> None:
        """Add an identifier if not already present."""
        for existing in result.identifiers:
            if existing.value.lower() == ident.value.lower() and existing.id_type == ident.id_type:
                # Update last_seen
                existing.last_seen = ident.first_seen
                return
        if len(result.identifiers) < self.max_identifiers:
            result.identifiers.append(ident)

    def _get_active_modules(self) -> list[str]:
        """Get list of modules to use, RE-first when 0-API mode is enabled.

        In 0-API mode the list is filtered to keyless-capable transports and
        stably sorted by transport priority so reverse-engineered/keyless
        sources run before API-keyed ones.
        """
        mods = list(self.modules) if self.modules else list(_facade._MODULE_INPUTS.keys())
        if self.no_api:
            mods = [m for m in mods if _facade.can_run_keyless(m)]
            mods.sort(key=_facade.transport_priority)
        return mods

    def _should_scan(self, mod_name: str, target: str) -> bool:
        """Return whether this module+target pair still needs scanning.

        Pure check — marking happens in ``_run_module_scan`` once the scan
        succeeds or fails permanently; transient failures are retried within
        ``_run_module_scan``'s bounded retry loop instead of being re-proposed
        in later iterations.
        """
        key = (mod_name, target.strip().lower())
        return key not in self._scanned_pairs
