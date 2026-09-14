"""Tests for the CLI scan command (validation + happy + error paths)."""

import json

import pytest

from src.cli.commands.scan_commands import scan
from src.core.models import ScanResult


def _fake_module(result=None):
    class FakeModule:
        name = "fake"

        def __init__(self):
            self.result = result

        async def scan(self, target, **kwargs):
            if self.result is None:
                return ScanResult(scan_id="s1", module="fake", target=target, findings=[])
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    return FakeModule()


class TestScanValidation:
    def test_invalid_output_format(self, capsys, monkeypatch):
        monkeypatch.setattr("src.cli.commands.scan_commands.get_module", lambda *a, **k: None)
        with pytest.raises(Exception) as exc:
            scan("test", module="gitleaks", output="bogus")
        assert exc.value.exit_code == 1
        assert "Unknown output format" in capsys.readouterr().err

    def test_unknown_module(self, capsys, monkeypatch):
        monkeypatch.setattr("src.cli.commands.scan_commands.get_module", lambda *a, **k: None)
        with pytest.raises(Exception) as exc:
            scan("test", module="bogus_module", output="json")
        assert exc.value.exit_code == 1
        assert "Unknown module" in capsys.readouterr().err


class TestScanHappy:
    def test_single_module_json_output(self, capsys, monkeypatch):
        fake = _fake_module()
        monkeypatch.setattr("src.cli.commands.scan_commands.get_module", lambda *a, **k: fake)
        monkeypatch.setattr("src.cli.commands.scan_commands.run_with_ai", lambda r, ai: r)
        monkeypatch.setattr("src.cli.commands.scan_commands.run_zkit_tracking", lambda r, s: r)
        scan("target.com", module="gitleaks", output="json")
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data[0]["module"] == "fake"
        assert data[0]["target"] == "target.com"

    def test_module_error_is_caught(self, capsys, monkeypatch):
        fake = _fake_module(result=RuntimeError("boom"))
        monkeypatch.setattr("src.cli.commands.scan_commands.get_module", lambda *a, **k: fake)
        monkeypatch.setattr("src.cli.commands.scan_commands.run_with_ai", lambda r, ai: r)
        scan("target.com", module="gitleaks", output="json")
        err = capsys.readouterr().err
        assert "fake: Error - boom" in err

    def test_scan_all_runs_all_scan_modules(self, capsys, monkeypatch):
        # module="all" runs ALL_SCAN_MODULES via get_module for each.
        fake = _fake_module()
        seen = []

        def fake_get_module(name, salt=""):
            seen.append(name)
            return fake

        monkeypatch.setattr("src.cli.commands.scan_commands.get_module", fake_get_module)
        monkeypatch.setattr("src.cli.commands.scan_commands.run_with_ai", lambda r, ai: r)
        scan("target.com", module="all", output="json")
        assert "gitleaks" in seen
        assert "phone" in seen
