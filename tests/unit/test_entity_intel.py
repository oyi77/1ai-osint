"""Unit tests for the Unified Entity Intelligence Database, Correlator, and Dossier Generator."""

from pathlib import Path

from typer.testing import CliRunner

from src.cli.main import app
from src.modules.entity_intel.correlator import EntityCorrelator
from src.modules.entity_intel.db import EntityIntelDB
from src.modules.entity_intel.dossier import DossierGenerator
from src.modules.entity_intel.entity_type import EntityType, detect_entity_type, normalize_identifier

runner = CliRunner()


def test_entity_type_detection():
    assert detect_entity_type("+62812345678") == EntityType.PHONE
    assert detect_entity_type("user@example.com") == EntityType.EMAIL
    assert detect_entity_type("0x71C836383791853791B37b37652614a865b16233") == EntityType.CRYPTO
    assert detect_entity_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == EntityType.CRYPTO
    assert detect_entity_type("github.com") == EntityType.DOMAIN
    assert detect_entity_type("johndoe") == EntityType.USERNAME


def test_entity_normalization():
    etype, norm = normalize_identifier("  User@Example.COM  ")
    assert etype == EntityType.EMAIL
    assert norm == "user@example.com"

    etype, norm = normalize_identifier("0812-3456-789", EntityType.PHONE)
    assert etype == EntityType.PHONE
    assert norm.startswith("+")

    etype, norm = normalize_identifier("@cool_hacker")
    assert etype == EntityType.USERNAME
    assert norm == "cool_hacker"


def test_entity_intel_db_lifecycle(tmp_path: Path):
    db_file = str(tmp_path / "test_intel.db")
    db = EntityIntelDB(db_file)

    # 1. Add observations
    obs1 = db.add_observation(
        "+62812345678",
        source="carrier",
        data={"carrier": "Telkomsel", "circle": "Jawa Timur"},
        confidence=0.9,
    )
    assert obs1.entity_id.startswith("ent-pho-")

    obs2 = db.add_observation(
        "+62812345678",
        source="getcontact",
        data={"name": "Ahmad", "tags": ["Ahmad Developer", "Ahmad 1ai"]},
        confidence=0.85,
    )
    assert obs2.entity_id == obs1.entity_id

    # 2. Query record
    rec = db.get_entity_record("+62812345678")
    assert rec is not None
    assert rec.entity_type == EntityType.PHONE
    assert len(rec.observations) == 2

    # 3. Link entities
    link = db.link_entities("+62812345678", "ahmad@dev.com", link_type="alias_of", confidence=0.8)
    assert link.source_entity == rec.entity_id

    # 4. Check linked record
    rec_updated = db.get_entity_record("+62812345678")
    assert rec_updated is not None
    assert len(rec_updated.links) == 1


def test_correlator_and_dossier(tmp_path: Path):
    db_file = str(tmp_path / "test_intel.db")
    db = EntityIntelDB(db_file)

    db.add_observation("+62812345678", "carrier", {"status": "active"}, confidence=0.9)
    db.add_observation("ahmad@dev.com", "data_leaks", {"breach": "Collection1"}, confidence=0.95)
    db.link_entities("+62812345678", "ahmad@dev.com", link_type="alias_of", confidence=0.85)

    correlator = EntityCorrelator(db)
    graph = correlator.correlate("+62812345678")
    assert graph.total_nodes >= 2
    assert graph.total_edges >= 1

    generator = DossierGenerator(db)
    dossier = generator.generate("+62812345678")
    assert dossier.target == "+62812345678"
    assert dossier.target_type == EntityType.PHONE
    assert dossier.risk_score >= 10.0

    md = generator.render_markdown(dossier)
    assert "# Intelligence Dossier:" in md
    assert "Executive Summary" in md


def test_cli_intel_and_dossier_commands(tmp_path: Path):
    db_file = str(tmp_path / "test_cli.db")
    db = EntityIntelDB(db_file)
    db.add_observation("target_alias", "social_recon", {"platform": "twitter"}, confidence=0.8)

    # 1. intel command
    result = runner.invoke(app, ["intel", "target_alias", "--db-path", db_file])
    assert result.exit_code == 0
    assert "Entity Intelligence: target_alias" in result.output
    assert "social_recon" in result.output

    # 2. dossier markdown command
    result_dos = runner.invoke(app, ["dossier", "target_alias", "--db-path", db_file])
    assert result_dos.exit_code == 0
    assert "# Intelligence Dossier: `target_alias`" in result_dos.output

    # 3. dossier json command
    result_json = runner.invoke(app, ["dossier", "target_alias", "--db-path", db_file, "-f", "json"])
    assert result_json.exit_code == 0
    assert '"target": "target_alias"' in result_json.output
