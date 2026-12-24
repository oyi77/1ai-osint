"""Full Dossier Generator (P0.3).

Generates a unified, correlated intelligence dossier across all modules,
observations, entity links, and threat/risk scores.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from src.modules.entity_intel.correlator import EntityCorrelator
from src.modules.entity_intel.db import EntityIntelDB
from src.modules.entity_intel.entity_type import normalize_identifier
from src.modules.entity_intel.models import DossierReport


class DossierGenerator:
    """Compiles a complete intelligence dossier from the EntityIntelDB and Correlator."""

    def __init__(self, db: Optional[EntityIntelDB] = None):
        self.db = db or EntityIntelDB()
        self.correlator = EntityCorrelator(self.db)

    def generate(self, identifier: str) -> DossierReport:
        """Generate a structured DossierReport for an identifier."""
        etype, norm_id = normalize_identifier(identifier)
        record = self.db.get_entity_record(norm_id)
        graph = self.correlator.correlate(norm_id)

        observations = record.observations if record else []

        # Calculate risk score based on findings, breach indicators, and connected entities
        risk_score = 10.0  # baseline
        key_findings = []

        for obs in observations:
            src = obs.source.lower()
            data_str = json.dumps(obs.data).lower()
            if any(k in src or k in data_str for k in ("breach", "leak", "compromised", "stealer", "infostealer")):
                risk_score += 25.0
                key_findings.append(f"Breach exposure detected via {obs.source}")
            if "crypto" in src or "wallet" in src:
                risk_score += 15.0
                key_findings.append(f"Cryptocurrency address association via {obs.source}")

        if graph.connected_entities:
            key_findings.append(f"Correlated with {len(graph.connected_entities)} related entities in intelligence graph")
            risk_score += min(len(graph.connected_entities) * 5.0, 30.0)

        risk_score = min(max(risk_score, 0.0), 100.0)

        # Confidence is derived from the average of observation confidence + correlation confidence
        conf_scores = [o.confidence for o in observations]
        if graph.connected_entities:
            conf_scores.extend(e.confidence for e in graph.connected_entities)
        avg_confidence = round(sum(conf_scores) / len(conf_scores), 2) if conf_scores else 0.5

        summary = (
            f"Intelligence dossier for target {norm_id} ({etype.value}). "
            f"Total observations: {len(observations)}. "
            f"Correlated nodes: {graph.total_nodes}, Edges: {graph.total_edges}. "
            f"Calculated risk: {risk_score:.1f}/100."
        )

        return DossierReport(
            target=norm_id,
            target_type=etype,
            summary=summary,
            risk_score=risk_score,
            confidence=avg_confidence,
            observations=observations,
            correlation_graph=graph,
            key_findings=key_findings,
            metadata={
                "db_path": self.db.db_path,
                "first_seen": record.first_seen.isoformat() if record else datetime.now(timezone.utc).isoformat(),
                "last_seen": record.last_seen.isoformat() if record else datetime.now(timezone.utc).isoformat(),
            },
        )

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
