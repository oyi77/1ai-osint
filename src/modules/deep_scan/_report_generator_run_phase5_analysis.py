"""Carved verbatim out of ``src/modules/deep_scan/report_generator.py`` — statements moved, no logic changed."""

from __future__ import annotations

from . import report_generator as _facade
from .report_generator import (
    Any,
    ConfidenceBreakdown,
    EvidenceItem,
    RiskAssessment,
    SourceIntelBlock,
)


def _run_phase5_analysis(report: Any, result: Any) -> None:
    """Run all Phase 5 CIA-level analytical layers on the completed report.

    Each layer degrades gracefully — a failure in one pillar never blocks others.
    Results are written directly to report fields.
    """
    # Pillar 6: Predictive Threat Modeling
    try:
        from src.modules.deep_scan.threat_model import PredictiveThreatModeler

        modeler = PredictiveThreatModeler()
        trajectory = modeler.predict_trajectory(report)
        report.threat_trajectory = trajectory
        report.briefing.threat_trajectory_summary = (
            f"Archetype: {trajectory.most_likely_archetype.value.replace('_', ' ').title()} "
            f"({trajectory.confidence} confidence). "
            + (trajectory.predicted_next_actions[0] if trajectory.predicted_next_actions else "")
        )
    except Exception as exc:
        _facade.logger.warning("Phase 5 threat model failed: %s", exc)

    # Pillar 7: Counterintelligence & Legend Detection
    try:
        from src.modules.identity_tracking.counterintel import CounterIntelAnalyzer

        ci_analyzer = CounterIntelAnalyzer()
        ci_assessment = ci_analyzer.assess_legend_probability(result)
        report.counterintel = ci_assessment
        report.briefing.counterintel_summary = (
            f"OPSEC: {ci_assessment.opsec_level.value.upper()} | "
            f"Legend probability: {ci_assessment.legend_confidence:.0%} | "
            + ("LEGEND SUSPECTED" if ci_assessment.is_likely_legend else "No legend detected")
        )
    except Exception as exc:
        _facade.logger.warning("Phase 5 counterintel failed: %s", exc)

    # Pillar 2: Behavioral Fingerprint (requires social evidence text)
    try:
        from src.modules.identity_tracking.behavioral_fingerprint import (
            LinguisticFingerprintAnalyzer,
        )

        analyzer = LinguisticFingerprintAnalyzer()
        texts = [ev.snippet for ev in report.evidence if ev.snippet and len(ev.snippet) > 20]

        # Phase 6 Injection: add actual deep scraped texts
        if hasattr(result, "scraped_texts") and result.scraped_texts:
            texts.extend(result.scraped_texts)

        if texts:
            fp = analyzer.analyze_texts(texts[:50], subject_id=report.target)
            report.behavioral_fingerprint = fp
    except Exception as exc:
        _facade.logger.warning("Phase 5 behavioral fingerprint failed: %s", exc)

    # Pillar 4: Geospatial OSINT
    try:
        from src.modules.deep_scan.geo_osint import GeoOSINTEngine

        geo_engine = GeoOSINTEngine()
        location_events = geo_engine.build_location_timeline(report.evidence)
        if location_events:
            geo_clusters = geo_engine._cluster_events(location_events)
            report.geo_clusters = [c.model_dump() if hasattr(c, "model_dump") else c for c in geo_clusters]
            if geo_clusters:
                report.briefing.geospatial_summary = (
                    f"{len(geo_clusters)} location cluster(s) identified. "
                    f"Primary cluster: {geo_clusters[0].label} "
                    f"({geo_clusters[0].evidence_count} evidence points, geohash {geo_clusters[0].geohash})."
                )
    except Exception as exc:
        _facade.logger.warning("Phase 5 geo OSINT failed: %s", exc)

    # Phase 6 Vision AI Injection
    try:
        if hasattr(result, "vision_scores") and result.vision_scores:
            avg_score = sum(result.vision_scores) / len(result.vision_scores)
            report.briefing.cia_bluf_plus = (
                report.briefing.cia_bluf_plus or ""
            ) + f" [VISION AI: Identities correlated across profiles with {avg_score:.0%} confidence.]"
    except Exception as exc:
        _facade.logger.warning("Phase 6 vision injection failed: %s", exc)


def _build_source_blocks(result: Any) -> list[SourceIntelBlock]:
    """Group raw findings into presentable per-source blocks."""
    grouped: dict[str, list[dict[str, _facade.Any]]] = {}

    for finding in getattr(result, "findings", []) or []:
        module = getattr(finding, "module", None) or "unknown"
        rd = dict(getattr(finding, "raw_data", None) or {})
        title = getattr(finding, "title", "") or ""
        desc = getattr(finding, "description", "") or ""

        if "platforms" in rd and isinstance(rd["platforms"], list):
            grouped.setdefault(module, []).append(dict(rd))
            continue

        if rd:
            if title:
                rd.setdefault("_title", title)
            if desc:
                rd.setdefault("_detail", desc)
            grouped.setdefault(module, []).append(rd)
        elif title or desc:
            grouped.setdefault(module, []).append({"_title": title, "_detail": desc})

    blocks: list[_facade.SourceIntelBlock] = []
    for idx, module in enumerate(sorted(grouped.keys()), start=1):
        records = grouped[module]
        blocks.append(
            _facade.SourceIntelBlock(
                block_id=f"p{idx}",
                module=module,
                title=_facade.source_display_name(module),
                description=_facade.source_blurb(module),
                records=records,
            )
        )
    return blocks


def _slugify(value: str) -> str:
    """Normalize a value for URL use: lowercase, remove spaces, strip special chars."""
    return _facade.re.sub(r"[^a-zA-Z0-9._-]", "", value.lower().replace(" ", ""))


def _build_platform_url(platform: str, value: str) -> str:
    """Reconstruct canonical platform URL when source didn't return one."""
    if not value:
        return ""
    p = (platform or "").lower()
    v = _slugify(value)
    urls = {
        "github": f"https://github.com/{v}",
        "gitlab": f"https://gitlab.com/{v}",
        "twitter": f"https://twitter.com/{v}",
        "instagram": f"https://instagram.com/{v}",
        "reddit": f"https://reddit.com/user/{v}",
        "linkedin": f"https://linkedin.com/in/{v}",
        "tiktok": f"https://tiktok.com/@{v}",
        "facebook": f"https://facebook.com/{v}",
        "youtube": f"https://youtube.com/@{v}",
    }
    return urls.get(p, "")


def _extract_evidence(result: Any) -> list[EvidenceItem]:
    """Walk all findings and pull out per-observation evidence from raw_data."""
    evidence: list[_facade.EvidenceItem] = []
    seen: set[tuple[str, str, str | None]] = set()

    for finding in result.findings:
        rd = finding.raw_data or {}
        source = finding.module or "unknown"
        reliability = _facade.rate_source(source)

        # Collect all identifiers present in raw_data (not just first match)
        identifiers_found: list[tuple[str, str]] = []
        for key, target_type in [
            ("username", "username"),
            ("email", "email"),
            ("phone", "phone"),
            ("nik", "nik"),
            ("address", "crypto"),
            ("domain", "domain"),
        ]:
            if key in rd:
                identifiers_found.append((str(rd[key]), target_type))

        # Walk platform lists (e.g., social_osint) — emit per-platform evidence
        if "platforms" in rd and isinstance(rd["platforms"], list):
            primary_ident = next((rd.get(k) for k in ["username", "email"] if k in rd), None)
            for plat in rd["platforms"]:
                if not isinstance(plat, dict):
                    continue
                platform = plat.get("platform", "?")
                url = plat.get("url") or _build_platform_url(platform, str(primary_ident or finding.title))
                status = plat.get("status")
                exists = plat.get("exists")
                # Do not include non-existent accounts in the final report
                if exists is False:
                    continue
                ev_key = (str(url), source, platform)
                if ev_key in seen:
                    continue
                seen.add(ev_key)
                evidence.append(
                    _facade.EvidenceItem(
                        id=f"ev-{_facade.uuid.uuid4().hex[:8]}",
                        identifier_value=str(primary_ident or platform),
                        identifier_type="username" if primary_ident else "platform",
                        source=source,
                        source_reliability=reliability,
                        url=url,
                        http_status=int(status) if isinstance(status, (int, float)) else None,
                        snippet="Profile confirmed active" if exists else "Profile visibility unconfirmed",
                        raw_data=plat,
                        confidence=0.9 if exists else 0.2,
                        notes=platform,
                    )
                )
            # Platforms also emit the identifier value itself
            if primary_ident:
                ident_key = (str(primary_ident), source, "username")
                if ident_key not in seen:
                    seen.add(ident_key)
                    evidence.append(
                        _facade.EvidenceItem(
                            id=f"ev-{_facade.uuid.uuid4().hex[:8]}",
                            identifier_value=str(primary_ident),
                            identifier_type="username",
                            source=source,
                            source_reliability=reliability,
                            url=rd.get("url"),
                            snippet=rd.get("snippet") or finding.description,
                            raw_data=rd,
                            confidence=0.7,
                        )
                    )

        # Emit evidence for each identifier found (non-platform case)
        else:
            for ident_value, ident_type in identifiers_found:
                ev_key = (ident_value, source, ident_type)
                if ev_key in seen:
                    continue
                seen.add(ev_key)
                evidence.append(
                    _facade.EvidenceItem(
                        id=f"ev-{_facade.uuid.uuid4().hex[:8]}",
                        identifier_value=ident_value,
                        identifier_type=ident_type,
                        source=source,
                        source_reliability=reliability,
                        url=rd.get("url") or rd.get("source_url"),
                        snippet=rd.get("snippet") or finding.description,
                        raw_data=rd,
                        confidence=0.7,
                    )
                )

            # Full structured record (breach / leak / people_finder rows)
            if rd and len(rd) > 1:
                primary = (
                    rd.get("email")
                    or rd.get("username")
                    or rd.get("phone")
                    or rd.get("name")
                    or rd.get("target")
                    or finding.title
                )
                record_key = (source, str(primary), "record")
                if record_key not in seen:
                    seen.add(record_key)
                    evidence.append(
                        _facade.EvidenceItem(
                            id=f"ev-{_facade.uuid.uuid4().hex[:8]}",
                            identifier_value=str(primary),
                            identifier_type="breach_record" if source.startswith("source_") else "record",
                            source=source,
                            source_reliability=reliability,
                            url=rd.get("source_url") or rd.get("url"),
                            snippet=finding.description or "",
                            raw_data=rd,
                            confidence=getattr(finding, "confidence", 0.7) or 0.7,
                            notes=rd.get("source") or rd.get("breach_name") or "",
                        )
                    )

    return evidence


def _compute_confidence(result: Any, evidence: list[EvidenceItem]) -> dict[str, ConfidenceBreakdown]:
    by_value: dict[str, _facade.ConfidenceBreakdown] = {}

    # Group evidence by identifier value
    for ev in evidence:
        key = ev.identifier_value
        if not key:
            continue
        cb = by_value.setdefault(key, _facade.ConfidenceBreakdown())
        cb.existence = max(cb.existence, ev.confidence)
        cb.temporal = max(cb.temporal, 0.7)  # freshly captured

    # Count cross-module corroboration
    sources_per_value: _facade.Counter = _facade.Counter()
    for ev in evidence:
        sources_per_value[ev.identifier_value] += 1

    total_modules = max(1, len({ev.source for ev in evidence}))
    for value, count in sources_per_value.items():
        cb = by_value[value]
        cb.cross_module = min(1.0, count / max(1, total_modules))
        # Uniqueness heuristic: emails/phones more unique than usernames
        if "@" in value:
            cb.uniqueness = 0.9
        elif _facade.re.match(r"^\+?\d[\d\-\s]{6,}$", value):
            cb.uniqueness = 0.8
        elif _facade.re.match(r"^0x[a-fA-F0-9]{40}$", value):
            cb.uniqueness = 1.0
        else:
            cb.uniqueness = 0.4
        cb.compute()

    return by_value


def _assess_risk(result: Any, evidence: list[EvidenceItem]) -> RiskAssessment:
    assessment = _facade.RiskAssessment()

    # Build identifier-value set for risk rules
    values = {ev.identifier_value for ev in evidence if ev.identifier_value}

    factors: list[_facade.RiskFactor] = []

    for rule_id, fn_name, desc, weight, level in _facade._RISK_RULES:
        check = globals().get(fn_name, lambda vs: False)
        triggered = bool(check(values))
        factors.append(
            _facade.RiskFactor(
                rule=rule_id,
                description=desc,
                weight=weight,
                triggered=triggered,
            )
        )

    assessment.factors = factors

    # Compute risk score and level
    triggered_factors = [f for f in factors if f.triggered]
    score = min(1.0, sum(f.weight for f in triggered_factors))
    assessment.score = score

    if score >= 0.7:
        assessment.level = _facade.RiskLevel.CRITICAL
    elif score >= 0.5:
        assessment.level = _facade.RiskLevel.HIGH
    elif score >= 0.25:
        assessment.level = _facade.RiskLevel.MEDIUM
    elif score > 0:
        assessment.level = _facade.RiskLevel.LOW
    else:
        assessment.level = _facade.RiskLevel.NONE

    # Reasoning
    if triggered_factors:
        assessment.reasoning = "; ".join(f.description for f in triggered_factors)
    else:
        assessment.reasoning = "No high-risk indicators detected"

    return assessment


def _has_nik_name_phone(values: set) -> bool:
    has_nik = any(_facade.re.match(r"^\d{16}$", v.replace(" ", "")) for v in values)
    has_phone = any(_facade.re.match(r"^\+?\d[\d\-\s]{6,}$", v) for v in values)
    has_name = any(" " in v and v.replace(" ", "").isalpha() for v in values)
    return has_nik and has_phone and has_name


def _has_nik(values: set) -> bool:
    return any(_facade.re.match(r"^\d{16}$", v.replace(" ", "")) for v in values)


def _has_mixer_tagged_crypto(values: set) -> bool:
    # Source would tag this; we can't infer from address alone
    return False


def _has_seed_phrase(values: set) -> bool:
    return any("seed" in v.lower() or "mnemonic" in v.lower() for v in values)


def _has_password(values: set) -> bool:
    return any("password" in v.lower() or "passwd" in v.lower() for v in values)


def _has_3plus_platforms(values: set) -> bool:
    return len(values) >= 3


def _has_phone(values: set) -> bool:
    return any(_facade.re.match(r"^\+?\d[\d\-\s]{6,}$", v) for v in values)


def _has_email(values: set) -> bool:
    return any("@" in v and "." in v for v in values)


def _has_nik_address_phone(values: set) -> bool:
    has_nik = any(_facade.re.match(r"^\d{16}$", v.replace(" ", "")) for v in values)
    has_phone = any(_facade.re.match(r"^\+?\d[\d\-\s]{6,}$", v) for v in values)
    has_address = any(("street" in v.lower() or "jalan" in v.lower() or "address" in v.lower()) for v in values)
    return has_nik and has_address and has_phone


def _has_multi_breach_password(values: set) -> bool:
    return any("breach" in v.lower() and "password" in v.lower() for v in values)


def _has_password_email(values: set) -> bool:
    has_pw = any("password" in v.lower() or "passwd" in v.lower() for v in values)
    has_email = any("@" in v and "." in v for v in values)
    return has_pw and has_email


def _has_dob_nik(values: set) -> bool:
    has_nik = any(_facade.re.match(r"^\d{16}$", v.replace(" ", "")) for v in values)
    has_dob = any(
        _facade.re.match(r"\d{4}[-/]\d{2}[-/]\d{2}", v) or _facade.re.match(r"\d{2}[-/]\d{2}[-/]\d{4}", v)
        for v in values
    )
    return has_dob and has_nik


def _has_crypto_key(values: set) -> bool:
    return any(
        "private_key" in v.lower()
        or "privatekey" in v.lower()
        or "seed phrase" in v.lower()
        or "mnemonic" in v.lower()
        or "0x" in v
        and len(v) == 66  # raw private key hex
        for v in values
    )
