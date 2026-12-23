"""Tests for LeakOSINT source adapter."""

from __future__ import annotations

import httpx
import pytest
from pytest import MonkeyPatch

from src.modules.sources.leakosint_source import (
    LeakOSINTSource,
    ProviderError,
    build_payload,
    normalize_limit,
)


def test_normalize_limit():
    assert normalize_limit(50) == 100
    assert normalize_limit(500) == 500
    assert normalize_limit(20000) == 10000


def test_build_payload():
    p = build_payload("test@example.com", 200, "ru", "json")
    assert p["request"] == ["test@example.com"]
    assert p["limit"] == 200
    assert p["lang"] == "ru"
    assert p["type"] == "json"

    p_list = build_payload(["a", "b"], 100, "en", "json")
    assert p_list["request"] == ["a", "b"]


@pytest.mark.asyncio
async def test_leakosint_search_success(monkeypatch: MonkeyPatch):
    async def fake_post(client, url, json=None):
        assert url == "https://leakosintapi.com/"
        assert json["token"] == "test-token"
        assert json["request"] == ["test@example.com"]
        return httpx.Response(
            200,
            json={
                "List": {
                    "CollectionA": {
                        "InfoLeak": "Found 1 record",
                        "Data": [{"email": "test@example.com", "password": "secret"}],
                    }
                }
            },
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    source = LeakOSINTSource(api_key="test-token")
    leaks = await source.search_for_address("test@example.com")
    assert len(leaks) >= 1
    assert any("CollectionA" in leak_item.text for leak_item in leaks)
    assert any("test@example.com" in leak_item.text for leak_item in leaks)


@pytest.mark.asyncio
async def test_leakosint_error_code(monkeypatch: MonkeyPatch):
    async def fake_post(client, url, json=None):
        return httpx.Response(200, json={"Error code": "Invalid token or limit exceeded"})

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    source = LeakOSINTSource(api_key="bad-token")
    import pytest

    with pytest.raises(ProviderError, match="Invalid token"):
        await source.search_for_address("test@example.com")


@pytest.mark.asyncio
async def test_leakosint_no_api_key():
    source = LeakOSINTSource(api_key="")
    leaks = await source.search_for_address("test@example.com")
    assert leaks == []
