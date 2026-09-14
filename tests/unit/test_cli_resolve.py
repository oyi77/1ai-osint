"""Tests for the CLI identity resolve command."""

import json

from src.cli.commands.identity_commands import resolve
from src.modules.sources.base import RawLeak


class _FakeSource:
    """Source with search_for_address interface."""

    async def search_for_address(self, addr):
        return [
            RawLeak(
                text="leaked secret text",
                source_name="fake",
                source_url="https://example.com/leak",
            )
        ]


class _FakeFetchSource:
    """Source with only fetch_raw_leaks interface."""

    async def fetch_raw_leaks(self):
        return [
            RawLeak(
                text="another leak",
                source_name="fake2",
                source_url="https://example.com/2",
            )
        ]


def _patch_env(monkeypatch):
    monkeypatch.setattr("src.modules.sources.discover_sources", lambda: {"fake": _FakeSource})
    monkeypatch.setattr("src.modules.crypto.leak_finder.extractor.extract_keys", lambda text: [])
    monkeypatch.setattr("src.core.compliance.source_allows_tier", lambda name, tier: True)


class TestResolve:
    def test_resolve_json_with_leak(self, capsys, monkeypatch):
        _patch_env(monkeypatch)
        resolve("test@example.com", output="json", ai=False, sources="all", timeout=5)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["module"] == "identity_resolve"
        assert data["status"] == "ok"
        assert any(f["title"] == "Leak from fake" for f in data["findings"])
        assert data["metadata"]["leaks_found"] == 1

    def test_resolve_fetch_fallback(self, capsys, monkeypatch):
        # A source with only fetch_raw_leaks should still be queried.
        monkeypatch.setattr("src.modules.sources.discover_sources", lambda: {"fake2": _FakeFetchSource})
        monkeypatch.setattr("src.modules.crypto.leak_finder.extractor.extract_keys", lambda text: [])
        monkeypatch.setattr("src.core.compliance.source_allows_tier", lambda name, tier: True)
        resolve("test@example.com", output="json", ai=False, sources="all", timeout=5)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["metadata"]["leaks_found"] == 1

    def test_resolve_source_blocked(self, capsys, monkeypatch):
        _patch_env(monkeypatch)
        monkeypatch.setattr("src.core.compliance.source_allows_tier", lambda name, tier: False)
        resolve("test@example.com", output="json", ai=False, sources="all", timeout=5)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["status"] == "partial"  # errors -> partial
        assert any("blocked" in e for e in data["metadata"]["errors"])

    def test_resolve_timeout(self, capsys, monkeypatch):
        import asyncio

        class SlowSource:
            async def search_for_address(self, addr):
                await asyncio.sleep(10)
                return []

        monkeypatch.setattr("src.modules.sources.discover_sources", lambda: {"slow": SlowSource})
        monkeypatch.setattr("src.modules.crypto.leak_finder.extractor.extract_keys", lambda text: [])
        monkeypatch.setattr("src.core.compliance.source_allows_tier", lambda name, tier: True)
        resolve("test@example.com", output="json", ai=False, sources="all", timeout=1)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert any("timeout" in e for e in data["metadata"]["errors"])
