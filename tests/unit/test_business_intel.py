"""Unit tests for Business and Lead Intelligence module and CLI."""

from pathlib import Path
from unittest.mock import AsyncMock, patch

from typer.testing import CliRunner

from src.cli.main import app
from src.modules.business_intel.models import BusinessLead
from src.modules.business_intel.tool import BusinessIntelTool
from src.modules.entity_intel.db import EntityIntelDB

runner = CliRunner()


def test_business_lead_model():
    lead = BusinessLead(
        name="Kopi Jombang",
        category="cafe",
        address="Jl. Merdeka 10, Jombang",
        phone="+628123456789",
        website="https://kopijombang.test",
        rating=4.5,
        reviews_count=120,
    )
    assert lead.name == "Kopi Jombang"
    assert lead.phone == "+628123456789"


def test_business_intel_analyze():
    tool = BusinessIntelTool()
    leads = [
        {"name": "A", "category": "cafe", "address": "Jombang", "phone": "123", "website": "a.test"},
        {"name": "B", "category": "shop", "address": "Jombang", "phone": None, "website": None},
    ]
    import asyncio
    analysis = asyncio.run(tool.analyze({"leads": leads}))
    assert analysis["total_leads"] == 2
    assert analysis["leads_with_phone"] == 1
    assert analysis["phone_coverage_pct"] == 50.0


def test_business_intel_search_mocked(tmp_path: Path):
    db_file = str(tmp_path / "test_biz.db")
    db = EntityIntelDB(db_file)
    tool = BusinessIntelTool(db=db)

    leads = [
        BusinessLead(
            name="Warung Soto Jombang",
            category="restaurant",
            address="Jl. Ahmad Yani, Jombang",
            phone="+628987654321",
            website="https://soto.test",
        )
    ]

    with patch.object(tool, "_query_leads", new_callable=AsyncMock, return_value=leads):
        import asyncio
        res = asyncio.run(tool.search("soto Jombang"))
        assert len(res.findings) == 1
        assert "Warung Soto Jombang" in res.findings[0].title

        # Verify entity recorded in DB
        record = db.get_entity_record("+628987654321")
        assert record is not None
        assert len(record.observations) == 1
        assert record.observations[0].source == "business_intel"


def test_cli_biz_command(tmp_path: Path):
    db_file = str(tmp_path / "test_biz_cli.db")
    leads = [
        BusinessLead(
            name="Jombang Coffee",
            category="cafe",
            address="Jl. Gus Dur, Jombang",
            phone="+628111222333",
        )
    ]

    with patch.object(BusinessIntelTool, "_query_leads", new_callable=AsyncMock, return_value=leads):
        result = runner.invoke(app, ["biz", "coffee Jombang", "--db-path", db_file])
        assert result.exit_code == 0
        assert "Jombang Coffee" in result.output
        assert "+628111222333" in result.output
