"""Tests for deep_scan handle_verifier (handle existence verification)."""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from src.modules.deep_scan.handle_verifier import (
    HandlePlatformResult,
    _compute_overall_confidence,
    _probe_platform,
    batch_verify_handles,
    verify_handle,
)


def _client_with(resp) -> AsyncMock:
    client = AsyncMock()
    client.get = AsyncMock(return_value=resp)
    return client


def _resp(status=200, text=""):
    r = MagicMock()
    r.status_code = status
    r.text = text
    return r


class TestProbePlatform:
    async def test_found_200(self):
        result = await _probe_platform(
            _client_with(_resp(200)),
            "foo",
            "github",
            {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"},
        )
        assert result.exists is True
        assert result.status == "found"

    async def test_telegram_not_found_body(self):
        cfg = {
            "type": "http_status",
            "url": "https://t.me/{handle}",
            "exists_on": "200",
            "not_found_text": "If you have Telegram",
        }
        result = await _probe_platform(_client_with(_resp(200, text="If you have Telegram")), "foo", "telegram", cfg)
        assert result.exists is False
        assert result.status == "not_found"

    async def test_404_not_found(self):
        result = await _probe_platform(
            _client_with(_resp(404)),
            "foo",
            "github",
            {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"},
        )
        assert result.exists is False
        assert result.status == "not_found"

    async def test_rate_limited(self):
        result = await _probe_platform(
            _client_with(_resp(429)),
            "foo",
            "github",
            {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"},
        )
        assert result.exists is False
        assert result.status == "error"
        assert "rate-limited" in result.detail

    async def test_other_status_error(self):
        result = await _probe_platform(
            _client_with(_resp(500)),
            "foo",
            "github",
            {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"},
        )
        assert result.status == "error"

    async def test_timeout(self):
        client = AsyncMock()
        client.get = AsyncMock(side_effect=httpx.TimeoutException("t"))
        result = await _probe_platform(
            client, "foo", "github", {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"}
        )
        assert result.status == "error"
        assert result.detail == "timeout"

    async def test_connect_error(self):
        client = AsyncMock()
        client.get = AsyncMock(side_effect=httpx.ConnectError("c"))
        result = await _probe_platform(
            client, "foo", "github", {"type": "http_status", "url": "https://github.com/{handle}", "exists_on": "200"}
        )
        assert result.status == "error"
        assert result.detail == "connection error"

    async def test_unknown_type(self):
        result = await _probe_platform(
            _client_with(_resp(200)), "foo", "x", {"type": "bogus", "url": "u", "exists_on": "200"}
        )
        assert result.status == "error"


class TestComputeConfidence:
    def test_zero_queried(self):
        assert _compute_overall_confidence({}, 0) == 0.0

    def test_found_3(self):
        r = {p: HandlePlatformResult(p, True, "found") for p in "abc"}
        assert _compute_overall_confidence(r, 3) == 0.9

    def test_found_2(self):
        r = {p: HandlePlatformResult(p, True, "found") for p in "ab"}
        assert _compute_overall_confidence(r, 2) == 0.7

    def test_found_1(self):
        r = {"a": HandlePlatformResult("a", True, "found")}
        assert _compute_overall_confidence(r, 1) == 0.5

    def test_all_errors(self):
        r = {"a": HandlePlatformResult("a", False, "error")}
        assert _compute_overall_confidence(r, 1) == 0.0

    def test_all_not_found(self):
        r = {"a": HandlePlatformResult("a", False, "not_found")}
        assert _compute_overall_confidence(r, 1) == 0.0

    def test_mixed_not_found_and_error(self):
        r = {
            "a": HandlePlatformResult("a", False, "not_found"),
            "b": HandlePlatformResult("b", False, "error"),
        }
        assert _compute_overall_confidence(r, 2) == 0.0


class TestVerifyHandle:
    async def test_verify_aggregates(self):
        # github 200 -> found, telegram 200 with text -> not_found, gitlab 404
        async def fake_get(url, **kw):
            if "github" in url:
                return _resp(200)
            if "t.me" in url:
                return _resp(200, text="If you have Telegram")
            return _resp(404)

        with patch("src.modules.deep_scan.handle_verifier.httpx.AsyncClient") as mc:
            client = AsyncMock()
            client.__aenter__ = AsyncMock(return_value=client)
            client.__aexit__ = AsyncMock(return_value=False)
            client.get = fake_get
            mc.return_value = client
            result = await verify_handle("somehandle")

        assert result.handle == "somehandle"
        assert result.found_count == 1  # github only
        assert result.queried_count == 3
        assert result.platforms["github"].exists is True
        assert result.platforms["telegram"].exists is False
        assert result.overall_confidence == 0.5  # 1 found

    async def test_verify_unknown_platform_skipped(self):
        with patch("src.modules.deep_scan.handle_verifier.httpx.AsyncClient") as mc:
            client = AsyncMock()
            client.__aenter__ = AsyncMock(return_value=client)
            client.__aexit__ = AsyncMock(return_value=False)
            client.get = AsyncMock(return_value=_resp(404))
            mc.return_value = client
            result = await verify_handle("x", platforms=["nonexistent"])

        assert result.queried_count == 0
        assert result.overall_confidence == 0.0


class TestBatchVerify:
    async def test_batch(self):
        with patch("src.modules.deep_scan.handle_verifier.httpx.AsyncClient") as mc:
            client = AsyncMock()
            client.__aenter__ = AsyncMock(return_value=client)
            client.__aexit__ = AsyncMock(return_value=False)
            client.get = AsyncMock(return_value=_resp(404))
            mc.return_value = client
            results = await batch_verify_handles(["a", "b"])

        assert set(results.keys()) == {"a", "b"}
        assert all(r.overall_confidence == 0.0 for r in results.values())
