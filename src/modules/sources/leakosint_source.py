"""LeakOSINT adapter for paid breach-data lookups.

Provider: https://leakosintapi.com/
Contract (see provider documentation): JSON POST with ``token`` and ``request``
(string or list). ``limit`` is 100..10000, ``lang`` defaults to ``en``,
``type`` is json/short/html (default json). Provider rate limit: 3 req/sec/IP.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time

import httpx

from src.core.config import settings
from src.modules.sources.base import RawLeak

logger = logging.getLogger(__name__)

BASE_URL = "https://leakosintapi.com/"
API_KEY_ENV = "LEAKOSINT_API_KEY"

MIN_LIMIT = 100
MAX_LIMIT = 10_000
DEFAULT_LIMIT = 100
DEFAULT_LANG = "en"
DEFAULT_TYPE = "json"

#: Provider hard rate ceiling is 3 requests/sec/IP. Burst 2 with a 0.4s
#: spacing caps us at ~2.5 req/s so bursts cannot trip the provider.
REQUEST_INTERVAL = 0.4
MAX_CONCURRENT = 4


class LeakOSINTError(Exception):
    """Provider error response or transport failure (safe message only)."""


class ProviderError(LeakOSINTError):
    """Provider returned a billing/validation/provider error payload."""


def normalize_limit(limit: int) -> int:
    """Clamp a requested limit to the provider's supported range."""
    return max(MIN_LIMIT, min(MAX_LIMIT, limit))


def build_payload(
    request: str | list[str],
    limit: int,
    lang: str,
    output_type: str,
) -> dict:
    """Build the JSON provider payload (no token — callers inject it)."""
    requests = request if isinstance(request, list) else [request]
    return {
        "request": requests,
        "limit": normalize_limit(limit),
        "lang": lang or DEFAULT_LANG,
        "type": output_type or DEFAULT_TYPE,
    }


def _auth_headers() -> dict[str, str]:
    token = os.getenv(API_KEY_ENV) or settings.leakosint_api_key
    if not token:
        return {}
    # Token travels only in the JSON body per provider contract; never in URLs.
    return {"Content-Type": "application/json"}


class LeakOSINTSource:
    """Query LeakOSINT for breach/leak data.

    Token is read from ``LEAKOSINT_API_KEY`` (env) or
    ``settings.leakosint_api_key``. The token is never logged.
    """

    def __init__(
        self,
        api_key: str | None = None,
        request_interval: float = REQUEST_INTERVAL,
        timeout: float = 60.0,
        max_concurrent: int = MAX_CONCURRENT,
    ):
        self.api_key = api_key if api_key is not None else os.getenv(API_KEY_ENV, "")
        self.request_interval = request_interval
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._last_request: float = 0.0
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def fetch_raw_leaks(self) -> list[RawLeak]:
        """LeakOSINT requires a target — no bulk fetch."""
        return []

    async def search_for_address(self, address: str) -> list[RawLeak]:
        """Search LeakOSINT for leaked records for ``address``."""
        if not self.api_key:
            logger.debug("LeakOSINT: no API key configured, skipping")
            return []

        async with self._semaphore:
            await self._rate_limit()
            payload = build_payload(address, DEFAULT_LIMIT, DEFAULT_LANG, DEFAULT_TYPE)
            payload["token"] = self.api_key
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                try:
                    resp = await client.post(BASE_URL, json=payload)
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    logger.warning("LeakOSINT request failed for '%s': %s", address, exc.__class__.__name__)
                    return []
                if resp.status_code != 200:
                    logger.warning("LeakOSINT HTTP %d for '%s'", resp.status_code, address)
                    return []
                try:
                    data = resp.json()
                except ValueError:
                    logger.warning("LeakOSINT returned invalid JSON for '%s'", address)
                    return []
                return self._parse(data, address)

    def _parse(self, data: dict, address: str) -> list[RawLeak]:
        if not isinstance(data, dict):
            return []
        if "Error code" in data:
            code = str(data["Error code"])[:120]
            raise ProviderError(f"LeakOSINT error code: {code}")
        entries = data.get("List")
        if not isinstance(entries, dict):
            return []
        leaks: list[RawLeak] = []
        for database_name, entry in entries.items():
            if database_name == "No results found" or not isinstance(entry, dict):
                continue
            info = entry.get("InfoLeak") or ""
            records = entry.get("Data") or []
            if not isinstance(records, list):
                records = []
            for record in records:
                if not isinstance(record, dict):
                    continue
                raw = {str(k): str(v) for k, v in record.items() if v is not None}
                leaks.append(
                    RawLeak(
                        text=f"LeakOSINT [{database_name}] for {address}: {info or raw}",
                        source_name="leakosint",
                        source_url=f"{BASE_URL}",
                        metadata={"database": database_name, "info": info},
                    )
                )
                if info:
                    leaks.append(
                        RawLeak(
                            text=f"LeakOSINT [{database_name}] summary for {address}: {info}",
                            source_name="leakosint",
                            source_url=f"{BASE_URL}",
                            metadata={"database": database_name, "info": info},
                        )
                    )
        return leaks

    async def _rate_limit(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_request
        if elapsed < self.request_interval:
            await asyncio.sleep(self.request_interval - elapsed)
        self._last_request = time.monotonic()


def _configured() -> bool:
    return bool(os.getenv(API_KEY_ENV) or settings.leakosint_api_key)


def _ensure_configured() -> None:
    if not _configured():
        raise LeakOSINTError(f"Set {API_KEY_ENV} to use the LeakOSINT adapter")
