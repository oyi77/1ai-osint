"""Tests for the CLI config/version/modules/plugins commands."""

from unittest.mock import MagicMock

import pytest

from src.cli.commands.config_commands import doctor, modules, plugins, version


class TestVersion:
    def test_prints_version(self, capsys):
        version()
        out = capsys.readouterr().out
        assert out.startswith("1ai-osint v")
        assert "v" in out


class TestModules:
    def test_lists_registered(self, capsys, monkeypatch):
        monkeypatch.setattr("src.modules.list_modules", lambda: ["email_osint", "data_leaks"])
        modules()
        out = capsys.readouterr().out
        assert "email_osint" in out
        assert "data_leaks" in out
        assert "2 modules" in out

    def test_extra_modules_line(self, capsys, monkeypatch):
        monkeypatch.setattr("src.modules.list_modules", lambda: ["email_osint"])
        modules()
        out = capsys.readouterr().out
        assert "Total: 1 modules" in out


class TestPlugins:
    def test_no_plugins(self, capsys, monkeypatch):
        registry = MagicMock()
        registry.list.return_value = []
        monkeypatch.setattr("src.cli.helpers.init_plugins", lambda: registry)
        plugins()
        out = capsys.readouterr().out
        assert "No plugins registered." in out

    def test_lists_plugins(self, capsys, monkeypatch):
        p = MagicMock()
        p.name = "example"
        p.version = "1.0"
        p.description = "An example"
        p.hooks = ["on_scan"]
        registry = MagicMock()
        registry.list.return_value = [p]
        monkeypatch.setattr("src.cli.helpers.init_plugins", lambda: registry)
        plugins()
        out = capsys.readouterr().out
        assert "example v1.0" in out
        assert "An example" in out
        assert "on_scan" in out
        assert "Total: 1 plugin(s)" in out


class TestDoctor:
    def test_ok_no_exit(self, capsys, monkeypatch):
        r = MagicMock()
        r.ok = True
        r.name = "python"
        monkeypatch.setattr("src.doctor.run_doctor", lambda: [r])
        monkeypatch.setattr("src.doctor.format_doctor_report", lambda x: "ALL GOOD")
        doctor()
        out = capsys.readouterr().out
        assert "ALL GOOD" in out

    def test_hard_fail_exits(self, monkeypatch):
        from click.exceptions import Exit as ClickExit

        r = MagicMock()
        r.ok = False
        r.name = "sherlock"  # not breach: prefix -> hard fail
        monkeypatch.setattr("src.doctor.run_doctor", lambda: [r])
        monkeypatch.setattr("src.doctor.format_doctor_report", lambda x: "BROKEN")
        with pytest.raises(ClickExit) as exc:
            doctor()
        assert exc.value.exit_code == 1

    def test_breach_fail_not_hard(self, capsys, monkeypatch):
        r = MagicMock()
        r.ok = False
        r.name = "breach:dehashed"  # breach prefix -> not hard fail
        monkeypatch.setattr("src.doctor.run_doctor", lambda: [r])
        monkeypatch.setattr("src.doctor.format_doctor_report", lambda x: "BREACH DOWN")
        doctor()  # should NOT raise
        out = capsys.readouterr().out
        assert "BREACH DOWN" in out
