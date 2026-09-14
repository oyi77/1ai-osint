"""Tests for the CLI crypto commands (leak_finder, sweep)."""

import pytest

from src.cli.commands.crypto_commands import leak_finder


class TestLeakFinderInvalidSource:
    def test_invalid_source_prints_error(self, capsys, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "test")
        with pytest.raises(Exception) as exc:
            leak_finder(
                continuous=False,
                address="",
                sources="bogus_source",
                interval=300,
                github_token="test",
            )
        assert exc.value.exit_code == 1
        err = capsys.readouterr().err
        assert "bogus_source" in err
        assert "Valid sources" in err or "available" in err
