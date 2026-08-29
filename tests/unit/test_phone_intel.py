"""Tests for the PhoneIntelTool aggregator (sources mocked)."""

import os
import tempfile
from unittest.mock import AsyncMock, patch

import pytest

from src.modules.phone_intel import PhoneIntelTool


@pytest.fixture
def db_path() -> str:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except OSError:
        pass


class TestPhoneIntelTool:
    async def test_aggregates_all_sources(self, db_path: str):
        tool = PhoneIntelTool(db_path=db_path)
        with patch.object(tool, "_fetch_getcontact", new_callable=AsyncMock) as gc_mock:
            gc_mock.return_value = {"profile": {"name": "Fikri"}, "tags": ["dev"]}
            with patch.object(tool, "_fetch_web", new_callable=AsyncMock) as web_mock:
                web_mock.return_value = {
                    "pages": [{"url": "https://example.com/fikri", "title": "Fikri"}],
                    "count": 1,
                }
                with patch.object(tool, "_fetch_carrier", new_callable=AsyncMock) as car_mock:
                    car_mock.return_value = {
                        "carrier": "Telkomsel",
                        "line_type": "mobile",
                        "country_code": "ID",
                    }
                    with patch.object(tool, "_fetch_truecaller", new_callable=AsyncMock) as tc_mock:
                        tc_mock.return_value = {"data": [{"name": "Fikri Izzudin"}]}
                        with patch.object(tool, "_fetch_whatsapp", new_callable=AsyncMock) as wa_mock:
                            wa_mock.return_value = {
                                "phone": "+6281347241993",
                                "presence": True,
                                "profile": {"about": "dev"},
                            }
                            result = await tool.search("+6281347241993")

        assert result.status == "ok"
        titles = {f.title for f in result.findings}
        assert "GetContact profile" in titles
        assert "Public pages mentioning this number" in titles
        assert "Carrier and line type" in titles
        assert "Truecaller entry" in titles
        assert "WhatsApp OSINT" in titles

        # All sources persisted to the shared DB.

    async def test_hudson_correlation_when_email_present(self, db_path: str):
        from src.modules.phone_intel import db as phone_db

        # GetContact profile with an email triggers Hudson Rock correlation.
        phone_db.save_lookup(
            db_path,
            "+6281347241993",
            "getcontact",
            {"profile": {"name": "Fikri", "email": "fikri@example.com"}, "tags": []},
            ttl_seconds=7 * 24 * 3600,
        )
        tool = PhoneIntelTool(db_path=db_path)
        with patch.object(tool, "_fetch_web", new_callable=AsyncMock) as web_mock:
            web_mock.return_value = {"pages": [], "count": 0}
            with patch.object(tool, "_fetch_carrier", new_callable=AsyncMock) as car_mock:
                car_mock.return_value = None
                with patch.object(tool, "_fetch_truecaller", new_callable=AsyncMock) as tc_mock:
                    tc_mock.return_value = None
                    with patch.object(tool, "_fetch_whatsapp", new_callable=AsyncMock) as wa_mock:
                        wa_mock.return_value = {"phone": "+6281347241993", "presence": True, "profile": {}}
                        with patch(
                            "src.modules.data_leaks.hudson_rock.HudsonRockIntel.search",
                            new_callable=AsyncMock,
                        ) as hr_mock:
                            hr_mock.return_value = {"stealers": [{"id": 1, "malware": "redline"}]}
                            result = await tool.search("+6281347241993")

        hr_mock.assert_awaited_once_with("email", "fikri@example.com")
        titles = {f.title for f in result.findings}
        assert "Hudson Rock infostealer hits" in titles
        # persisted
        assert phone_db.get_lookup(db_path, "+6281347241993", "hudson") is not None

    async def test_one_source_failure_does_not_break_others(self, db_path: str):
        tool = PhoneIntelTool(db_path=db_path)
        with patch.object(tool, "_fetch_getcontact", new_callable=AsyncMock) as gc_mock:
            gc_mock.return_value = {"profile": {"name": "Fikri"}, "tags": []}
            with patch.object(tool, "_fetch_web", new_callable=AsyncMock) as web_mock:
                web_mock.side_effect = RuntimeError("web down")  # one source fails
                with patch.object(tool, "_fetch_carrier", new_callable=AsyncMock) as car_mock:
                    car_mock.return_value = None
                    with patch.object(tool, "_fetch_truecaller", new_callable=AsyncMock) as tc_mock:
                        tc_mock.return_value = None
                        with patch.object(tool, "_fetch_whatsapp", new_callable=AsyncMock) as wa_mock:
                            wa_mock.return_value = {"phone": "+6281347241993", "presence": True, "profile": {}}
                            result = await tool.search("+6281347241993")
        # web failed but getcontact + whatsapp still produced findings
        assert result.status == "ok"
        titles = {f.title for f in result.findings}
        assert "GetContact profile" in titles
        assert "WhatsApp OSINT" in titles

    async def test_non_phone_partial_note(self, db_path: str):
        tool = PhoneIntelTool(db_path=db_path)
        result = await tool.search("not-a-phone")
        assert result.status == "partial"
        assert "not a valid phone number" in (result.metadata.get("note") or "")

    async def test_non_phone_partial(self, db_path: str):
        tool = PhoneIntelTool(db_path=db_path)
        result = await tool.search("not-a-phone")
        assert result.status == "partial"
        assert len(result.findings) == 0

    async def test_serves_from_db_without_refetch(self, db_path: str):
        from src.modules.phone_intel import db as phone_db

        # Seed a fresh getcontact entry so the source is NOT invoked.
        phone_db.save_lookup(
            db_path,
            "+6281347241993",
            "getcontact",
            {"profile": {"name": "Cached"}, "tags": []},
            ttl_seconds=7 * 24 * 3600,
        )
        tool = PhoneIntelTool(db_path=db_path)
        with patch.object(tool, "_fetch_getcontact", new_callable=AsyncMock) as gc_mock:
            with patch.object(tool, "_fetch_web", new_callable=AsyncMock) as web_mock:
                web_mock.return_value = {"pages": [], "count": 0}
                with patch.object(tool, "_fetch_carrier", new_callable=AsyncMock) as car_mock:
                    car_mock.return_value = None
                    with patch.object(tool, "_fetch_truecaller", new_callable=AsyncMock) as tc_mock:
                        tc_mock.return_value = None
                        with patch.object(tool, "_fetch_whatsapp", new_callable=AsyncMock) as wa_mock:
                            wa_mock.return_value = {"phone": "+6281347241993", "presence": True, "profile": {}}
                            result = await tool.search("+6281347241993")

        gc_mock.assert_not_awaited()  # served from DB
        assert result.status == "ok"
        profile = [f for f in result.findings if f.title == "GetContact profile"][0]
        assert profile.raw_data["name"] == "Cached"
