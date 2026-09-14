"""Tests for the CLI monitor command (first iteration + loop exit)."""

import pytest

from src.cli.commands.monitor_commands import monitor


class TestMonitor:
    def test_first_iteration_runs(self, capsys, monkeypatch):
        async def _stop_sleep(*a, **kw):
            raise KeyboardInterrupt  # break the infinite loop after iteration 1

        monkeypatch.setattr("src.cli.commands.monitor_commands.asyncio.sleep", _stop_sleep)
        monkeypatch.setattr("src.modules.sources.discover_sources", lambda: {})
        with pytest.raises(KeyboardInterrupt):
            monitor("test@example.com", interval=1, sources="all", telegram=False)
        captured = capsys.readouterr()
        assert "Monitoring: test@example.com" in captured.err
        assert "Iteration 1" in captured.err
        assert "Summary: 0 new leaks, 0 new keys" in captured.out

    def test_monitor_with_source_error(self, capsys, monkeypatch):
        async def _stop_sleep(*a, **kw):
            raise KeyboardInterrupt

        class BoomSource:
            async def search_for_address(self, addr):
                raise RuntimeError("boom")

        monkeypatch.setattr("src.cli.commands.monitor_commands.asyncio.sleep", _stop_sleep)
        monkeypatch.setattr("src.modules.sources.discover_sources", lambda: {"boom": BoomSource})
        monkeypatch.setattr("src.modules.crypto.leak_finder.extractor.extract_keys", lambda text: [])
        monkeypatch.setattr("src.core.compliance.source_allows_tier", lambda name, tier: True)
        with pytest.raises(KeyboardInterrupt):
            monitor("x@y.com", interval=1, sources="all", telegram=False)
        err = capsys.readouterr().err
        assert "[boom] Error: boom" in err
