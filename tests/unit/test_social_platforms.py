"""Unit tests for SocialOSINTTool TikTok and Instagram platforms."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from src.core.models import Severity
from src.modules.social_osint import SocialOSINTTool


def test_platforms_contains_tiktok():
    tool = SocialOSINTTool()
    assert "tiktok" in tool.PLATFORMS
    assert "instagram" in tool.PLATFORMS


def test_search_tiktok_profile_found():
    tool = SocialOSINTTool()
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        finding = asyncio.run(tool._search_tiktok("cool_creator"))
        assert finding is not None
        assert "TikTok Profile Found: cool_creator" in finding.title
        assert finding.severity == Severity.INFO
        assert finding.raw_data.get("username") == "cool_creator"


def test_search_instagram_profile_found():
    tool = SocialOSINTTool()
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        finding = asyncio.run(tool._search_instagram("cool_creator"))
        assert finding is not None
        assert "Instagram Profile Found: cool_creator" in finding.title
        assert finding.severity == Severity.INFO
        assert finding.raw_data.get("username") == "cool_creator"


def test_social_scan_includes_tiktok_and_instagram():
    tool = SocialOSINTTool()
    mock_resp_404 = MagicMock()
    mock_resp_404.status_code = 404

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp_404):
        res = asyncio.run(tool.scan("target_user"))
        assert res.module == "social_osint"
        assert res.metadata["platforms_checked"] >= 7
