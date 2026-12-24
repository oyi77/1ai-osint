"""Full Dossier Generator (P0.3).

Generates a unified, correlated intelligence dossier across all modules,
observations, entity links, and threat/risk scores.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Optional

from src.modules.entity_intel.correlator import EntityCorrelator
from src.modules.entity_intel.db import EntityIntelDB
from src.modules.entity_intel.entity_type import normalize_identifier
from src.modules.entity_intel.models import DossierReport
from src.modules.entity_intel.risk_scorer import RiskScorer

logger = logging.getLogger(__name__)


class DossierGenerator:
    """Compiles a complete intelligence dossier from the EntityIntelDB and Correlator."""

    def __init__(self, db: Optional[EntityIntelDB] = None):
        self.db = db or EntityIntelDB()
        self.correlator = EntityCorrelator(self.db)
        self.risk_scorer = RiskScorer()

    def generate(self, identifier: str) -> DossierReport:
        """Generate a structured DossierReport for an identifier."""
        etype, norm_id = normalize_identifier(identifier)
        record = self.db.get_entity_record(norm_id)
        graph = self.correlator.correlate(norm_id)

        observations = record.observations if record else []
        last_seen = record.last_seen if record else None

        # Multidimensional risk breakdown & anomaly detection
        risk_breakdown = self.risk_scorer.calculate_risk(observations, graph, last_seen=last_seen)

        key_findings = list(risk_breakdown.factors)
        if risk_breakdown.anomalies:
            key_findings.extend([f"ANOMALY: {a}" for a in risk_breakdown.anomalies])

        summary = (
            f"Intelligence dossier for target {norm_id} ({etype.value}). "
            f"Total observations: {len(observations)}. "
            f"Correlated nodes: {graph.total_nodes}, Edges: {graph.total_edges}. "
            f"Risk Level: {risk_breakdown.level.upper()} ({risk_breakdown.score}/100)."
        )

        return DossierReport(
            target=norm_id,
            target_type=etype,
            summary=summary,
            risk_score=risk_breakdown.score,
            confidence=risk_breakdown.confidence,
            observations=observations,
            correlation_graph=graph,
            key_findings=key_findings,
            metadata={
                "db_path": self.db.db_path,
                "risk_level": risk_breakdown.level,
                "anomalies": risk_breakdown.anomalies,
                "first_seen": record.first_seen.isoformat() if record else datetime.now(timezone.utc).isoformat(),
                "last_seen": record.last_seen.isoformat() if record else datetime.now(timezone.utc).isoformat(),
            },
        )

    async def enrich_with_ai(self, dossier: DossierReport) -> DossierReport:
        """Enrich executive summary using OmniRouteClient when available."""
        from src.ai.omniroute_client import OmniRouteClient

        prompt = (
            f"You are a senior intelligence analyst. Provide an executive BLUF assessment for target '{dossier.target}' "
            f"({dossier.target_type.value}) with calculated risk {dossier.risk_score}/100.\n"
            f"Key findings:\n" + "\n".join(f"- {f}" for f in dossier.key_findings[:8]) + "\n"
            f"Observations: {len(dossier.observations)}, Connected nodes: {dossier.correlation_graph.total_nodes if dossier.correlation_graph else 0}.\n"
            f"Provide a concise, factual 2-3 sentence intelligence summary."
        )

        try:
            client = OmniRouteClient()
            response = await client.async_chat(
                [{"role": "user", "content": prompt}],
                max_tokens=250,
                temperature=0.2,
            )
            ai_summary = response.strip()
            if ai_summary:
                dossier.summary = f"{ai_summary}\n\n[Baseline: {dossier.summary}]"
        except Exception as exc:
            logger.debug("AI enrichment skipped or failed: %s", exc)

        return dossier

    def render_markdown(self, dossier: DossierReport) -> str:
        """Render dossier report as clean, operational Markdown."""
        lines = [
            f"# Intelligence Dossier: `{dossier.target}`",
            "",
            f"**Dossier ID**: `{dossier.dossier_id}`  ",
            f"**Entity Type**: `{dossier.target_type.value}`  ",
            f"**Generated**: `{dossier.generated_at.isoformat()}`  ",
            f"**Risk Score**: `{dossier.risk_score:.1f}/100` | **Confidence**: `{dossier.confidence:.2f}`  ",
            "",
            "## Executive Summary",
            dossier.summary,
            "",
        ]

        if dossier.key_findings:
            lines.extend([
                "## Key Findings",
                *[f"- {finding}" for finding in dossier.key_findings],
                "",
            ])

        lines.extend([
            "## Source Observations",
            f"Total recorded observations: {len(dossier.observations)}",
            "",
        ])

        if dossier.observations:
            lines.extend([
                "| Source | Confidence | Fetched At | Details |",
                "|---|---|---|---|",
            ])
            for obs in dossier.observations:
                sample = json.dumps(obs.data, ensure_ascii=False)
                if len(sample) > 80:
                    sample = sample[:77] + "..."
                lines.append(f"| `{obs.source}` | {obs.confidence} | {obs.fetched_at.strftime('%Y-%m-%d %H:%M')} | {sample} |")
            lines.append("")

        if dossier.correlation_graph and dossier.correlation_graph.connected_entities:
            lines.extend([
                "## Entity Correlation Graph",
                f"Graph density: {dossier.correlation_graph.total_nodes} nodes, {dossier.correlation_graph.total_edges} edges.",
                "",
                "| Connected Entity ID | Type | Edge Confidence | Link Relationship | Sources |",
                "|---|---|---|---|---|",
            ])
            for ent in dossier.correlation_graph.connected_entities:
                lines.append(
                    f"| `{ent.entity_id}` | `{ent.entity_type.value}` | {ent.confidence} | {', '.join(ent.link_types)} | {', '.join(ent.sources)} |"
                )
            lines.append("")

        return "\n".join(lines)
