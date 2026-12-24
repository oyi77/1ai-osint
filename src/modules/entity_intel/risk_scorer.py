"""Risk Scoring and Anomaly Detection for Unified Entity Intelligence (P3.2).

Computes granular threat scoring, risk level categorization, anomaly indicators,
and freshness metrics across entity observations and correlation graphs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from src.modules.entity_intel.models import CorrelationGraph, Observation


class RiskBreakdown:
    """Detailed risk scoring metrics and factor attribution."""

    def __init__(
        self,
        score: float,
        level: str,
        factors: list[str],
        anomalies: list[str],
        confidence: float,
    ):
        self.score = round(min(max(score, 0.0), 100.0), 1)
        self.level = level  # critical, high, medium, low, info
        self.factors = factors
        self.anomalies = anomalies
        self.confidence = confidence

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "factors": self.factors,
            "anomalies": self.anomalies,
            "confidence": self.confidence,
        }


class RiskScorer:
    """Calculates multidimensional risk score and detects anomalies for an entity."""

    def calculate_risk(
        self,
        observations: list[Observation],
        graph: CorrelationGraph,
        last_seen: datetime | None = None,
    ) -> RiskBreakdown:
        score = 10.0  # baseline
        factors: list[str] = []
        anomalies: list[str] = []

        # 1. Breach exposure evaluation
        breach_count = 0
        for obs in observations:
            src = obs.source.lower()
            data_str = json.dumps(obs.data).lower()
            if any(k in src or k in data_str for k in ("breach", "leak", "compromised", "stealer", "infostealer")):
                breach_count += 1
                if "stealer" in src or "infostealer" in data_str:
                    score += 30.0
                    factors.append(f"Infostealer malware credential exposure ({obs.source})")
                else:
                    score += 20.0
                    factors.append(f"Data breach hit recorded ({obs.source})")

        if breach_count >= 3:
            anomalies.append(f"High breach density: target present in {breach_count} separate breach databases")

        # 2. Crypto involvement & mixers
        for obs in observations:
            src = obs.source.lower()
            data_str = json.dumps(obs.data).lower()
            if "crypto" in src or "wallet" in src:
                score += 15.0
                factors.append(f"Cryptocurrency wallet association ({obs.source})")
            if any(m in data_str for m in ("mixer", "tumbler", "tornado", "wasabi")):
                score += 35.0
                factors.append("Association with privacy mixer or anonymization protocol")
                anomalies.append("Cryptocurrency mixer interaction detected")

        # 3. Correlation network density
        connected_count = len(graph.connected_entities)
        if connected_count > 0:
            network_bump = min(connected_count * 4.0, 25.0)
            score += network_bump
            factors.append(f"Graph correlation with {connected_count} connected entities (+{network_bump:.1f})")

        if connected_count >= 10:
            anomalies.append(f"High correlation degree: {connected_count} linked entities may indicate automated syndicate")

        # 4. Freshness penalty/adjustment
        if last_seen:
            days_ago = (datetime.now(timezone.utc) - last_seen).total_seconds() / 86400.0
            if days_ago < 7.0 and breach_count > 0:
                score += 10.0
                factors.append("Active recency: breach exposure seen within last 7 days")

        final_score = min(max(score, 0.0), 100.0)

        # Categorize level
        if final_score >= 80.0:
            level = "critical"
        elif final_score >= 60.0:
            level = "high"
        elif final_score >= 40.0:
            level = "medium"
        elif final_score >= 20.0:
            level = "low"
        else:
            level = "info"

        # Calculate confidence
        conf_scores = [o.confidence for o in observations]
        if graph.connected_entities:
            conf_scores.extend(e.confidence for e in graph.connected_entities)
        avg_conf = round(sum(conf_scores) / len(conf_scores), 2) if conf_scores else 0.5

        return RiskBreakdown(
            score=final_score,
            level=level,
            factors=factors,
            anomalies=anomalies,
            confidence=avg_conf,
        )
