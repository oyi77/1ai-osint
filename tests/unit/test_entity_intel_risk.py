"""Unit tests for RiskScorer and AI-enhanced DossierGenerator."""

from datetime import datetime, timezone

from src.modules.entity_intel.dossier import DossierGenerator
from src.modules.entity_intel.entity_type import EntityType
from src.modules.entity_intel.risk_scorer import RiskScorer


def test_risk_scorer_baseline_and_breach():
    scorer = RiskScorer()

    from src.modules.entity_intel.models import Observation

    obs = [
        Observation(
            id="o-1",
            entity_id="ent-a",
            entity_type=EntityType.EMAIL,
            source="data_leaks",
            data={"breach": "Collection#1", "leaked_field": "password"},
            confidence=0.9,
            status="ok",
            fetched_at=datetime.now(timezone.utc),
        ),
        Observation(
            id="o-2",
            entity_id="ent-a",
            entity_type=EntityType.EMAIL,
            source="stealer_logs",
            data={"stealer": "RedLine", "urls": ["example.com"]},
            confidence=0.95,
            status="ok",
            fetched_at=datetime.now(timezone.utc),
        ),
    ]

    from src.modules.entity_intel.models import CorrelatedEntity, CorrelationGraph

    graph = CorrelationGraph(
        anchor_entity="ent-a",
        anchor_type=EntityType.EMAIL,
        total_nodes=2,
        total_edges=1,
        connected_entities=[
            CorrelatedEntity(
                entity_id="ent-b",
                entity_type=EntityType.DOMAIN,
                confidence=0.8,
                link_types=["co-occurrence"],
                sources=["data_leaks"],
            )
        ],
    )

    breakdown = scorer.calculate_risk(obs, graph, last_seen=datetime.now(timezone.utc))
    assert breakdown.score > 10.0
    assert breakdown.level in {"low", "medium", "high", "critical", "info"}
    assert breakdown.confidence > 0.0


def test_risk_scorer_critical_threshold():
    scorer = RiskScorer()

    from src.modules.entity_intel.models import Observation

    obs = []
    for i in range(5):
        obs.append(
            Observation(
                id=f"o-{i}",
                entity_id="ent-a",
                entity_type=EntityType.EMAIL,
                source=f"breach_src_{i}",
                data={"breach": f"leak_{i}", "severity": "high"},
                confidence=0.8,
                status="ok",
                fetched_at=datetime.now(timezone.utc),
            )
        )

    from src.modules.entity_intel.models import CorrelationGraph

    graph = CorrelationGraph(
        anchor_entity="ent-a",
        anchor_type=EntityType.EMAIL,
        total_nodes=10,
        total_edges=15,
    )
    breakdown = scorer.calculate_risk(obs, graph)
    assert breakdown.score >= 80.0
    assert breakdown.level == "critical"
    assert len(breakdown.anomalies) > 0


def test_dossier_generates_risk_metadata(tmp_path):
    from src.modules.entity_intel.db import EntityIntelDB

    db_file = str(tmp_path / "test_risk_dossier.db")
    db = EntityIntelDB(db_file)
    db.add_observation("target@example.com", "data_leaks", {"breach": "x"}, confidence=0.9)

    generator = DossierGenerator(db)
    dossier = generator.generate("target@example.com")
    assert dossier.risk_score > 10.0
    assert dossier.metadata["risk_level"] in {"critical", "high", "medium", "low", "info"}

    md = generator.render_markdown(dossier)
    assert f"Risk Level: {dossier.metadata['risk_level'].upper()}" in md
