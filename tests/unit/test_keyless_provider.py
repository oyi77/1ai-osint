"""Tests for the people_finder keyless social provider."""

from unittest.mock import MagicMock, patch

import httpx

from src.modules.people_finder.keyless import _ENDPOINTS, KeylessSocialProvider


def _resp(status, url):
    r = MagicMock()
    r.status_code = status
    r.url = url
    return r


def _provider():
    p = KeylessSocialProvider()
    p._limiter.wait = MagicMock()
    p._cache.get = MagicMock(return_value=None)
    p._cache.set = MagicMock()
    return p


class TestKeylessSocialProvider:
    def test_all_found(self):
        p = _provider()
        n = len(_ENDPOINTS)
        responses = [_resp(200, f"https://x.com/{i}") for i in range(n)]
        client = MagicMock()
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.get.side_effect = responses
        with patch("httpx.Client", return_value=client):
            result = p.search("octocat")
        assert len(result) == n
        assert all(v["status"] == "found" for v in result.values())
        assert p._cache.set.call_count == n

    def test_all_not_found(self):
        p = _provider()
        n = len(_ENDPOINTS)
        responses = [_resp(404, f"https://x.com/{i}") for i in range(n)]
        client = MagicMock()
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.get.side_effect = responses
        with patch("httpx.Client", return_value=client):
            result = p.search("ghostuser")
        assert result == {}
        # negatives cached
        assert p._cache.set.call_count == n

    def test_mixed(self):
        p = _provider()
        n = len(_ENDPOINTS)
        responses = [
            _resp(200, "https://found.example") if i % 2 == 0 else _resp(404, "https://x.com/nf") for i in range(n)
        ]
        client = MagicMock()
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.get.side_effect = responses
        with patch("httpx.Client", return_value=client):
            result = p.search("mixed")
        assert any(v["status"] == "found" for v in result.values())

    def test_all_http_errors(self):
        p = _provider()
        client = MagicMock()
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.get.side_effect = httpx.HTTPError("down")
        with patch("httpx.Client", return_value=client):
            result = p.search("user")
        assert "error" in result

    def test_uses_cache(self):
        p = _provider()
        p._cache.get = MagicMock(return_value={"found": True, "url": "https://github.com/octocat"})
        client = MagicMock()
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.get = MagicMock()
        with patch("httpx.Client", return_value=client):
            result = p.search("octocat")
        # cached -> no HTTP calls
        client.get.assert_not_called()
        assert "github" in result
        assert result["github"]["status"] == "found"
