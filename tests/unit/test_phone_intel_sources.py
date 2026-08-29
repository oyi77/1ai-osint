"""Unit tests for the phone_intel source classes (web, whatsapp, carrier, truecaller, hudson)."""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from src.modules.data_leaks.hudson_rock import HudsonRockIntel
from src.modules.phone_intel.carrier import PhoneCarrierLookup
from src.modules.phone_intel.truecaller import TruecallerLookup
from src.modules.phone_intel.web_search import PhoneWebSearch, _clean, _extract_real_url
from src.modules.phone_intel.whatsapp_osint import WhatsAppOSINT


def _mock_client(get=None, post=None):
    client = AsyncMock()
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    if get is not None:
        client.get = get
    if post is not None:
        client.post = post
    return client


def _resp(status=200, text="", json_data=None):
    r = MagicMock()
    r.status_code = status
    r.text = text
    if json_data is not None:
        r.json.return_value = json_data
    else:
        r.json.side_effect = ValueError("no json")
    return r


# --- web_search -------------------------------------------------------------


class TestPhoneWebSearch:
    async def test_parses_ddg_html(self):
        html = (
            '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Ffikri">Fikri</a>'
            '<a class="result__snippet">profile page</a>'
        )
        client = _mock_client(get=AsyncMock(return_value=_resp(text=html)))
        ws = PhoneWebSearch(request_delay=0)
        with patch("httpx.AsyncClient", return_value=client):
            results = await ws.search("+6281347241993")
        assert len(results) == 1
        assert results[0]["url"] == "https://example.com/fikri"
        assert results[0]["title"] == "Fikri"
        assert results[0]["snippet"] == "profile page"
        assert results[0]["engine"] == "duckduckgo"

    async def test_skips_ddg_links_and_dedupes(self):
        html = (
            '<a class="result__a" href="https://duckduckgo.com/x">ddg</a>'
            '<a class="result__a" href="https://a.com/1">a</a>'
            '<a class="result__a" href="https://a.com/1">a dup</a>'
        )
        client = _mock_client(get=AsyncMock(return_value=_resp(text=html)))
        ws = PhoneWebSearch(request_delay=0)
        with patch("httpx.AsyncClient", return_value=client):
            results = await ws.search("+6281347241993")
        assert [r["url"] for r in results] == ["https://a.com/1"]

    async def test_http_error_returns_empty(self):
        client = _mock_client(get=AsyncMock(side_effect=httpx.HTTPError("boom")))
        ws = PhoneWebSearch(request_delay=0)
        with patch("httpx.AsyncClient", return_value=client):
            results = await ws.search("+6281347241993")
        assert results == []

    def test_extract_real_url_uddg(self):
        assert _extract_real_url("//duckduckgo.com/l/?uddg=https%3A%2F%2Fa.com%2Fx&rut=1") == "https://a.com/x"
        assert _extract_real_url("https://plain.com") == "https://plain.com"
        assert _extract_real_url("") == ""

    def test_clean_strips_tags_and_unescapes(self):
        assert _clean("<b>Hello &amp; bye</b>") == "Hello & bye"


# --- whatsapp_osint ---------------------------------------------------------


class TestWhatsAppOSINT:
    async def test_presence_true_on_200(self):
        client = _mock_client(get=AsyncMock(return_value=_resp(status=200)))
        wa = WhatsAppOSINT()
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["presence"] is True

    async def test_presence_false_on_redirect_without_send(self):
        r = _resp(status=301)
        r.headers = {"location": "/ineligible"}
        client = _mock_client(get=AsyncMock(return_value=r))
        wa = WhatsAppOSINT()
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["presence"] is False

    async def test_presence_true_on_redirect_with_send(self):
        r = _resp(status=302)
        r.headers = {"location": "/send"}
        client = _mock_client(get=AsyncMock(return_value=r))
        wa = WhatsAppOSINT()
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["presence"] is True

    async def test_no_token_no_profile_call(self):
        client = _mock_client(get=AsyncMock(return_value=_resp(status=200)))
        wa = WhatsAppOSINT()  # no token
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["profile"] == {}
        assert not wa.profile_available

    async def test_token_returns_profile(self):
        r = _resp(status=200, json_data={"about": "dev", "isBusiness": True})
        client = _mock_client(get=AsyncMock(return_value=r))
        wa = WhatsAppOSINT(token="tok")
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["profile"]["about"] == "dev"

    async def test_presence_normalizes_zero_prefix(self):
        # 0812... is normalized to 62812... before the wa.me call.
        client = _mock_client(get=AsyncMock(return_value=_resp(status=200)))
        wa = WhatsAppOSINT()
        with patch("httpx.AsyncClient", return_value=client) as mc:
            result = await wa.lookup("081234567890")
        assert result["presence"] is True
        # the normalized number was used in the request
        call_args = mc.return_value.__aenter__.return_value.get.await_args
        assert "6281234567890" in str(call_args)

    async def test_profile_http_error_returns_none(self):
        client = _mock_client(get=AsyncMock(side_effect=httpx.HTTPError("boom")))
        wa = WhatsAppOSINT(token="t")
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["profile"] == {}

    async def test_token_invalid_returns_none_profile(self):
        r = _resp(status=401)
        client = _mock_client(get=AsyncMock(return_value=r))
        wa = WhatsAppOSINT(token="bad")
        with patch("httpx.AsyncClient", return_value=client):
            result = await wa.lookup("+6281347241993")
        assert result["profile"] == {}


# --- carrier ----------------------------------------------------------------


class TestPhoneCarrierLookup:
    async def test_no_key_skips(self):
        carrier = PhoneCarrierLookup(api_key="")
        assert not carrier.available
        assert await carrier.lookup("+6281347241993") is None

    async def test_lookup_returns_data(self):
        data = {"carrier": "Telkomsel", "line_type": "mobile", "is_valid_number": True}
        client = _mock_client(get=AsyncMock(return_value=_resp(json_data=data)))
        carrier = PhoneCarrierLookup(api_key="k")
        with patch("httpx.AsyncClient", return_value=client):
            result = await carrier.lookup("+6281347241993")
        assert result["carrier"] == "Telkomsel"

    async def test_invalid_number(self):
        data = {"is_valid_number": False, "phone": "+6281347241993"}
        client = _mock_client(get=AsyncMock(return_value=_resp(json_data=data)))
        carrier = PhoneCarrierLookup(api_key="k")
        with patch("httpx.AsyncClient", return_value=client):
            result = await carrier.lookup("+6281347241993")
        assert result["valid"] is False

    async def test_http_error_returns_none(self):
        client = _mock_client(get=AsyncMock(side_effect=httpx.HTTPError("boom")))
        carrier = PhoneCarrierLookup(api_key="k")
        with patch("httpx.AsyncClient", return_value=client):
            assert await carrier.lookup("+6281347241993") is None


# --- truecaller -------------------------------------------------------------


class TestTruecallerLookup:
    async def test_no_token_skips(self):
        tc = TruecallerLookup(token="")
        assert not tc.available
        assert await tc.lookup("+6281347241993") is None

    async def test_lookup_returns_data(self):
        data = {"data": [{"name": "Fikri Izzudin"}]}
        client = _mock_client(post=AsyncMock(return_value=_resp(json_data=data)))
        tc = TruecallerLookup(token="t")
        with patch("httpx.AsyncClient", return_value=client):
            result = await tc.lookup("+6281347241993")
        assert result["data"][0]["name"] == "Fikri Izzudin"

    async def test_unauthorized_returns_none(self):
        client = _mock_client(post=AsyncMock(return_value=_resp(status=403)))
        tc = TruecallerLookup(token="bad")
        with patch("httpx.AsyncClient", return_value=client):
            assert await tc.lookup("+6281347241993") is None

    async def test_http_error_returns_none(self):
        client = _mock_client(post=AsyncMock(side_effect=httpx.HTTPError("boom")))
        tc = TruecallerLookup(token="t")
        with patch("httpx.AsyncClient", return_value=client):
            assert await tc.lookup("+6281347241993") is None


# --- hudson rock ------------------------------------------------------------


class TestHudsonRockIntel:
    async def test_search_by_email(self):
        data = {"stealers": [{"id": 1, "malware": "redline"}]}
        client = _mock_client(get=AsyncMock(return_value=_resp(json_data=data)))
        hr = HudsonRockIntel()
        with patch("httpx.AsyncClient", return_value=client):
            result = await hr.search("email", "fikri@example.com")
        assert result["stealers"][0]["malware"] == "redline"

    async def test_unknown_kind_returns_none(self):
        hr = HudsonRockIntel()
        assert await hr.search("bogus", "x") is None

    async def test_http_error_returns_none(self):
        client = _mock_client(get=AsyncMock(side_effect=httpx.HTTPError("boom")))
        hr = HudsonRockIntel()
        with patch("httpx.AsyncClient", return_value=client):
            assert await hr.search("email", "x@y.com") is None
