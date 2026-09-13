"""Carved verbatim out of ``src/modules/deep_scan/report_generator.py`` — statements moved, no logic changed."""

from __future__ import annotations

from . import report_generator as _facade
from .report_generator import (
    Any,
    EvidenceItem,
    IdentityGraph,
    IntelReport,
    PivotSuggestion,
    RiskAssessment,
    TimelineEntry,
)


def _build_timeline(result: Any, evidence: list[EvidenceItem]) -> list[TimelineEntry]:
    from datetime import datetime, timezone

    from src.modules.deep_scan.timeline_builder import TimelineBuilder

    # Extract findings and breach records from result if available
    findings = getattr(result, "findings", []) or []
    scan_results = getattr(result, "scan_results", []) or []
    breach_records = []
    for sr in scan_results:
        if hasattr(sr, "breach_records"):
            breach_records.extend(sr.breach_records)

    # Build rich timeline entries
    entries = TimelineBuilder.build(findings, breach_records)

    # Create seen set based on timestamp and detail
    seen_keys = {(t.timestamp.isoformat() if t.timestamp else "", t.detail) for t in entries}

    # Fallback/complement: add evidence captured events
    for ev in evidence:
        ts = ev.captured_at
        detail = f"{ev.identifier_type}={ev.identifier_value} on {ev.source}" + (f" ({ev.url})" if ev.url else "")
        key = (ts.isoformat() if ts else "", detail)
        if key not in seen_keys:
            seen_keys.add(key)
            entries.append(
                _facade.TimelineEntry(
                    timestamp=ts,
                    source=ev.source,
                    event="evidence_captured",
                    detail=detail,
                    confidence=ev.confidence,
                )
            )

    # Sort final timeline chronologically
    entries.sort(key=lambda x: x.timestamp if x.timestamp else datetime.min.replace(tzinfo=timezone.utc))
    return entries


def _build_graph(result: Any, evidence: list[EvidenceItem]) -> IdentityGraph:
    graph = _facade.IdentityGraph()

    # Central node: target
    target_id = "target"
    graph.nodes.append(
        _facade.IdentityNode(
            id=target_id,
            label=result.target,
            type="name",
            weight=1.0,
        )
    )

    seen_node_ids: set[str] = set()
    for ident in result.identifiers:
        node_id = f"ident-{ident.id_type.value}-{ident.value}"
        if node_id in seen_node_ids:
            continue
        seen_node_ids.add(node_id)
        graph.nodes.append(
            _facade.IdentityNode(
                id=node_id,
                label=ident.value if len(ident.value) <= 30 else ident.value[:27] + "...",
                type=ident.id_type.value,
                weight=ident.confidence,
                metadata=ident.metadata or {},
            )
        )
        graph.edges.append(
            _facade.IdentityEdge(
                source_id=target_id,
                target_id=node_id,
                relationship="linked_to",
                weight=ident.confidence,
            )
        )

    # Platform nodes + edges from evidence
    for ev in evidence:
        if not ev.url:
            continue
        plat_id = f"plat-{ev.notes or ev.source}"
        if plat_id not in seen_node_ids:
            seen_node_ids.add(plat_id)
            graph.nodes.append(
                _facade.IdentityNode(
                    id=plat_id,
                    label=ev.notes or ev.source,
                    type="social",
                    weight=0.5,
                )
            )

        # Find which identifier this evidence is about
        ident_id = None
        for ident in result.identifiers:
            if ident.value == ev.identifier_value:
                ident_id = f"ident-{ident.id_type.value}-{ident.value}"
                break
        if not ident_id:
            ident_id = target_id

        graph.edges.append(
            _facade.IdentityEdge(
                source_id=ident_id,
                target_id=plat_id,
                relationship="found_on",
                weight=ev.confidence,
                evidence_ids=[ev.id],
            )
        )

    return graph


def _guess_email(username: str, target: str) -> str:
    user = _facade.re.sub(r"[^a-zA-Z0-9._-]", "", username.lower().replace(" ", ""))
    if user:
        return f"{user}@"
    return ""


def _suggest_pivots(result: Any, evidence: list[EvidenceItem]) -> list[PivotSuggestion]:
    pivots: list[_facade.PivotSuggestion] = []
    seen: set[tuple[str, str]] = set()

    def _add(target_type: str, value: str, rationale: str, priority: int, sources: list[str]):
        if not value or value.startswith(("http://", "https://")):
            return
        key = (target_type, value)
        if key in seen:
            return
        seen.add(key)
        pivots.append(
            _facade.PivotSuggestion(
                target_type=target_type,
                target_value=value,
                rationale=rationale,
                priority=priority,
                expected_sources=sources,
            )
        )

    for ident in result.identifiers:
        if ident.id_type == _facade.IdentifierType.USERNAME:
            if ident.value.startswith(("http://", "https://")):
                continue
            _add(
                "email",
                _guess_email(ident.value, result.target),
                f"Username '{ident.value}' likely has a Gravatar or GitHub email",
                priority=2,
                sources=["github", "gravatar", "hunter"],
            )
            _add(
                "phone",
                f"Username {ident.value} on phone lookup",
                f"Username '{ident.value}' may have associated phone",
                priority=3,
                sources=["truecaller", "leakcheck"],
            )
        elif ident.id_type == _facade.IdentifierType.EMAIL:
            user = ident.value.split("@")[0]
            _add(
                "username",
                user,
                f"Extract local-part '{user}' for username search",
                priority=1,
                sources=["github", "twitter", "instagram"],
            )
            _add(
                "domain",
                ident.value.split("@", 1)[1],
                f"Investigate domain {ident.value.split('@', 1)[1]}",
                priority=2,
                sources=["whois", "domain_recon"],
            )
        elif ident.id_type == _facade.IdentifierType.PHONE:
            _add(
                "email",
                f"phone:{ident.value}",
                f"Run reverse phone lookup for {ident.value}",
                priority=2,
                sources=["leakcheck", "dehashed"],
            )
        elif ident.id_type == _facade.IdentifierType.CRYPTO_ADDRESS:
            _add(
                "username",
                f"address:{ident.value[:10]}",
                f"Track funding source for {ident.value[:10]}...",
                priority=1,
                sources=["etherscan", "blockchain_info"],
            )

    return pivots


def _summarize(result: Any, evidence: list[EvidenceItem], risk: RiskAssessment) -> str:
    n_evidence = len(evidence)
    n_platforms = len({e.notes for e in evidence if e.notes})
    n_modules = len({e.source for e in evidence if e.source != "input"})
    parts = [
        f"Scan of '{result.target}' completed in {result.duration_sec:.1f}s "
        f"across {n_modules} module(s) and {result.iterations} iteration(s).",
        f"Collected {n_evidence} evidence item(s) from {n_platforms} distinct platform(s).",
        f"Overall risk: {risk.level.value.upper()} (score {risk.score:.2f}).",
    ]
    return " ".join(parts)


def _collect_warnings(result: Any, evidence: list[EvidenceItem]) -> list[str]:
    warnings: list[str] = []
    if result.errors:
        warnings.append(f"{len(result.errors)} module error(s) — see timeline")
    if not evidence:
        warnings.append("No evidence collected — all sources returned 0 results")
    low_conf = [e for e in evidence if e.confidence < 0.3]
    if low_conf:
        warnings.append(f"{len(low_conf)} low-confidence evidence item(s) — verify manually")
    return warnings


def _build_correlation(zkit_result: Any) -> list[dict]:
    """Convert ZKIT CorrelationResult to serializable dicts for the report."""
    clusters: list[dict] = []
    for entity in getattr(zkit_result, "resolved_entities", []):
        clusters.append(
            {
                "entity_id": getattr(entity, "entity_id", ""),
                "zkit_hashes": getattr(entity, "zkit_hashes", []),
                "attribute_types": getattr(entity, "attribute_types", {}),
                "confidence": getattr(entity, "confidence", 0.0),
                "source_modules": getattr(entity, "source_modules", []),
                "evidence": getattr(entity, "correlation_evidence", []),
            }
        )
    return clusters


def generate_intel_report(result: Any) -> IntelReport:
    """Build a full IntelReport from a DeepScanResult."""
    report = _facade.IntelReport(
        report_id=f"intel-{_facade.uuid.uuid4().hex[:12]}",
        target=result.target,
        started_at=result.started_at,
        completed_at=result.completed_at,
        duration_sec=result.duration_sec,
        iterations=result.iterations,
    )

    evidence = _facade._extract_evidence(result)
    report.evidence = evidence
    report.modules_run = sorted({e.source for e in evidence if e.source != "input"})

    # Per-identifier confidence breakdown
    report.confidence_by_identifier = _facade._compute_confidence(result, evidence)

    # Risk matrix
    report.risk = _facade._assess_risk(result, evidence)

    # Timeline
    report.timeline = _build_timeline(result, evidence)

    # Identity graph
    report.identity_graph = _build_graph(result, evidence)

    # Pivots
    report.pivots = _suggest_pivots(result, evidence)

    # ZKIT correlation
    if getattr(result, "zkit_result", None):
        report.correlation_clusters = _build_correlation(result.zkit_result)
        report.correlation_stats = result.zkit_result.graph_stats if hasattr(result.zkit_result, "graph_stats") else {}

    # Summary + warnings
    report.summary = _summarize(result, evidence, report.risk)
    report.warnings = _collect_warnings(result, evidence)

    report.source_blocks = _facade._build_source_blocks(result)
    modules_from_blocks = {b.module for b in report.source_blocks}
    report.modules_run = sorted(set(report.modules_run) | modules_from_blocks)

    report.briefing = _facade.build_operational_briefing(result, report)

    try:
        from src.modules.identity_tracking.neo4j_export import export_neo4j_json

        report.correlation_stats = report.correlation_stats or {}
        report.correlation_stats["neo4j"] = export_neo4j_json(report.identity_graph)
    except Exception as exc:
        _facade.logger.warning("Neo4j export failed: %s", exc)

    # Phase 5: CIA-level analytical layers (synchronous, all gracefully degrade on error)
    _facade._run_phase5_analysis(report, result)

    return report


def generate_intel_report_with_ai(result: Any, *, use_ai: bool = False) -> Any:
    """Build intel report with optional AI enhancement."""
    report = generate_intel_report(result)
    if use_ai:
        from src.modules.deep_scan.ai_briefing import enhance_briefing_with_ai

        enhance_briefing_with_ai(report, result)
    return report
