"""Business & Lead Intelligence module.

Scrapes and resolves local commercial leads, store fronts, and business listings
(name, phone, address, website) via OpenStreetMap Overpass and web search,
and writes structured phone/business entities to EntityIntelDB.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Optional

import httpx

from src.core.models import Finding, ScanResult, Severity
from src.core.rate_limiter import RateLimiter
from src.modules.base.base import BaseOSINTTool
from src.modules.business_intel.models import BusinessLead
from src.modules.entity_intel.db import EntityIntelDB

logger = logging.getLogger(__name__)


class BusinessIntelTool(BaseOSINTTool):
    """Business and lead intelligence tool for discovering local establishments."""

    name = "business_intel"
    description = "Discovers local business leads, addresses, and contact phone numbers."
    version = "0.1.0"

    def __init__(
        self,
        db: Optional[EntityIntelDB] = None,
        timeout: float = 20.0,
        zkit_salt: Optional[str] = None,
    ):
        super().__init__(zkit_salt=zkit_salt)
        self.db = db or EntityIntelDB()
        self.timeout = timeout
        self._rate_limiter = RateLimiter(requests_per_minute=30, burst=5)

    async def search(self, query: str, **kwargs: Any) -> ScanResult:
        """Search for businesses matching a query string (e.g. 'coffee shop Jombang')."""
        return await self.scan(query, **kwargs)

    async def scan(self, target: str, **kwargs: Any) -> ScanResult:
        """Scan/query for businesses and persist extracted phone leads into EntityIntelDB."""
        scan_id = f"scan-biz-{uuid.uuid4().hex[:8]}"
        leads = await self._query_leads(target)

        findings: list[Finding] = []
        for lead in leads:
            finding_id = f"find-biz-{uuid.uuid4().hex[:8]}"
            finding = Finding(
                id=finding_id,
                scan_id=scan_id,
                module=self.name,
                title=f"Business Lead: {lead.name}",
                description=f"{lead.category} located at {lead.address}. Phone: {lead.phone or 'N/A'}",
                severity=Severity.INFO,
                raw_data=lead.model_dump(),
            )
            findings.append(finding)

            # Automatically persist phone lead into Unified Entity Intel DB
            if lead.phone:
                try:
                    self.db.add_observation(
                        identifier=lead.phone,
                        source="business_intel",
                        data={
                            "business_name": lead.name,
                            "category": lead.category,
                            "address": lead.address,
                            "website": lead.website,
                        },
                        confidence=0.85,
                    )
                except Exception as exc:
                    logger.debug("Failed to store business phone observation: %s", exc)

        return ScanResult(
            scan_id=scan_id,
            module=self.name,
            target=target,
            findings=findings,
            metadata={"total_leads": len(leads), "leads": [lead.model_dump() for lead in leads]},
        )

    async def analyze(self, data: Any, **kwargs: Any) -> dict[str, Any]:
        """Analyze leads data and calculate contact phone coverage."""
        if isinstance(data, ScanResult):
            leads = data.metadata.get("leads", [])
        elif isinstance(data, dict):
            leads = data.get("leads", [])
        elif isinstance(data, list):
            leads = data
        else:
            leads = []

        total = len(leads)
        with_phone = sum(1 for lead in leads if lead.get("phone"))
        with_website = sum(1 for lead in leads if lead.get("website"))

        return {
            "total_leads": total,
            "leads_with_phone": with_phone,
            "leads_with_website": with_website,
            "phone_coverage_pct": round((with_phone / total * 100), 1) if total > 0 else 0.0,
        }

    async def learn(self, feedback: dict[str, Any], **kwargs: Any) -> None:
        """Process analyst feedback on false positive business leads."""
        pass

    async def _query_leads(self, query: str) -> list[BusinessLead]:
        """Query Nominatim / OpenStreetMap Overpass for places matching query."""
        leads: list[BusinessLead] = []
        try:
            await self._rate_limiter.acquire_async(key="biz:nominatim")
            headers = {"User-Agent": "1ai-osint-agent/1.0 (osint-research@1ai.internal)"}
            params = {
                "q": query,
                "format": "json",
                "addressdetails": "1",
                "extratags": "1",
                "limit": "15",
            }
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    "https://nominatim.openstreetmap.org/search",
                    params=params,
                    headers=headers,
                )
                if resp.status_code == 200:
                    places = resp.json()
                    for p in places:
                        extratags = p.get("extratags", {})
                        address_obj = p.get("address", {})
                        phone = (
                            extratags.get("phone")
                            or extratags.get("contact:phone")
                            or extratags.get("contact:mobile")
                        )
                        website = (
                            extratags.get("website")
                            or extratags.get("contact:website")
                            or extratags.get("url")
                        )
                        city = (
                            address_obj.get("city")
                            or address_obj.get("town")
                            or address_obj.get("village")
                            or address_obj.get("county")
                            or ""
                        )
                        road = address_obj.get("road", "")
                        addr_str = f"{road}, {city}".strip(", ") or p.get("display_name", "")

                        leads.append(
                            BusinessLead(
                                name=p.get("name") or p.get("display_name", "").split(",")[0],
                                category=p.get("type", "commercial"),
                                address=addr_str,
                                phone=phone,
                                website=website,
                                place_id=str(p.get("place_id", "")),
                                source="osm_nominatim",
                            )
                        )
        except Exception as exc:
            logger.debug("Nominatim search failed for '%s': %s", query, exc)

        return leads
