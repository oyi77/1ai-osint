"""Unit tests for monitoring alerters (Telegram and Webhook) and CLI watch/monitor-check."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from src.cli.main import app
from src.modules.monitoring.models import ChangeEvent, ChangeSeverity, ChangeType
from src.modules.monitoring.telegram_alerter import TelegramAlerter
from src.modules.monitoring.webhook_alerter import WebhookAlerter

runner = CliRunner()


def test_telegram_alerter_delivery():
    alerter = TelegramAlerter(bot_token="test_bot_token", chat_id="12345678")
    event = ChangeEvent(
        event_id="evt-test-1",
        target="alice_target",
        change_type=ChangeType.NEW_BREACH,
        severity=ChangeSeverity.HIGH,
        description="Password found in breach dump",
        source_module="data_leaks",
    )

    with patch("httpx.post") as mock_post:
        mock_post.return_value = MagicMock(status_code=200)
        sent = alerter.send(event)
        assert sent is True
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert "api.telegram.org/bottest_bot_token/sendMessage" in args[0]
        assert kwargs["json"]["chat_id"] == "12345678"


def test_webhook_alerter_delivery():
    alerter = WebhookAlerter(webhook_url="https://hooks.example.com/alerts")
    event = ChangeEvent(
        event_id="evt-test-2",
        target="bob_target",
        change_type=ChangeType.NEW_CRYPTO_ADDRESS,
        severity=ChangeSeverity.MEDIUM,
        description="New cryptocurrency wallet linked",
        source_module="crypto",
    )

    with patch("httpx.post") as mock_post:
        mock_post.return_value = MagicMock(status_code=200)
        sent = alerter.send(event)
        assert sent is True
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert args[0] == "https://hooks.example.com/alerts"
        assert kwargs["json"]["source"] == "1ai-osint"


def test_cli_watch_command(tmp_path: Path):
    result = runner.invoke(app, ["watch", "charlie_subject", "--target-type", "email", "--interval", "12"])
    assert result.exit_code == 0
    assert "Added target charlie_subject" in result.output
    assert "every 12h" in result.output


def test_cli_monitor_check_command(tmp_path: Path):
    result = runner.invoke(app, ["monitor-check", "david_subject"])
    assert result.exit_code == 0
    assert "Monitor check complete for david_subject" in result.output
