"""Tests for the CLI node/master commands."""

import json
from unittest.mock import MagicMock

import pytest

from src.cli.commands.node_commands import master, node


class TestNodeMissingToken:
    def test_no_token_exits(self, monkeypatch):
        monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
        with pytest.raises(Exception) as exc:
            node("start", node_id="n1", master_chat_id="1", api_port=8420)
        assert exc.value.exit_code == 1


class TestNodeUnknownAction:
    def test_unknown_action(self, capsys, monkeypatch):
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tok")
        monkeypatch.setenv("MASTER_CHAT_ID", "1")
        with pytest.raises(Exception) as exc:
            node("bogus", node_id="n1", master_chat_id="1", api_port=8420)
        assert exc.value.exit_code == 1
        assert "Unknown action" in capsys.readouterr().err


class TestNodeStatus:
    def test_status_json(self, capsys, monkeypatch):
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tok")
        monkeypatch.setenv("MASTER_CHAT_ID", "1")
        agent = MagicMock()
        status = MagicMock()
        status.to_dict.return_value = {"node_id": "n1", "status": "ok"}
        agent.get_status.return_value = status
        monkeypatch.setattr("src.modules.node.agent.NodeAgent", lambda **kw: agent)
        node("status", node_id="n1", master_chat_id="1", api_port=8420)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["node_id"] == "n1"


class TestMasterMissingToken:
    def test_no_token_exits(self, monkeypatch):
        monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
        with pytest.raises(Exception) as exc:
            master("start", allowed_chat_ids="")
        assert exc.value.exit_code == 1


class TestMasterUnknownAction:
    def test_unknown_action(self, capsys, monkeypatch):
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tok")
        monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")
        with pytest.raises(Exception) as exc:
            master("bogus", allowed_chat_ids="")
        assert exc.value.exit_code == 1
        assert "Unknown action" in capsys.readouterr().err
