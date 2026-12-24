"""Unit tests for ScheduledScanRunner and scan --schedule CLI option."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from typer.testing import CliRunner

from src.cli.main import app
from src.modules.entity_intel.db import EntityIntelDB
from src.scheduler.runner import ScheduledScanRunner

runner = CliRunner()


def test_scheduled_scan_runner_single_target(tmp_path: Path):
    db_file = str(tmp_path / "test_sched.db")
    db = EntityIntelDB(db_file)
    runner_obj = ScheduledScanRunner(db=db)

    mock_report = MagicMock()
    mock_report.model_dump.return_value = {
        "briefing": {
            "subject": {
                "primary_name": "Target Person",
                "emails": ["target@example.com"],
            }
        }
    }

    with patch("src.modules.deep_scan.engine.DeepScanEngine.scan", new_callable=AsyncMock, return_value=mock_report):
        res = asyncio.run(runner_obj.run_single_target("target@example.com"))
        assert res["target"] == "target@example.com"
        assert res["events_detected"] >= 1
        assert "scanned_at" in res

        # Verify snapshot stored in DB
        snap = db.get_snapshot("target@example.com")
        assert snap is not None
        assert snap["briefing"]["subject"]["primary_name"] == "Target Person"


def test_cli_scan_schedule_option(tmp_path: Path):
    mock_res = {
        "target": "alice@corp.test",
        "scanned_at": "2026-12-25T00:00:00Z",
        "events_detected": 2,
        "alerts_sent": 0,
    }

    with patch("src.scheduler.runner.ScheduledScanRunner.run_single_target", new_callable=AsyncMock, return_value=mock_res):
        result = runner.invoke(app, ["scan", "alice@corp.test", "--schedule", "daily"])
        assert result.exit_code == 0
        assert "Running scheduled scan on single target 'alice@corp.test'" in result.output
        assert "alice@corp.test" in result.output
