"""Sherlock source adapter for username enumeration with normalized parser."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import tempfile
from typing import List

from src.modules.sources.base import RawLeak

logger = logging.getLogger(__name__)


class SherlockSource:
    """Use sherlock-project to find usernames across social networks with normalized output."""

    def __init__(self, timeout: float = 120.0):
        self.timeout = timeout

    async def fetch_raw_leaks(self) -> List[RawLeak]:
        """Sherlock requires a username target — no bulk fetch."""
        return []

    async def search_for_address(self, address: str) -> List[RawLeak]:
        """Search for a username across social networks using sherlock with normalized output."""
        leaks: List[RawLeak] = []
        sherlock_path = shutil.which("sherlock")
        if not sherlock_path:
            logger.debug("Sherlock: binary not found, skipping")
            return leaks

        try:
            with tempfile.NamedTemporaryFile(
                suffix=".json",
                delete=False,
            ) as tmp:
                out_path = tmp.name
            try:
                proc = await asyncio.create_subprocess_exec(
                    sherlock_path,
                    address,
                    "--print-found",
                    "--json",
                    out_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _stdout, _stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=self.timeout
                )
                with open(out_path, encoding="utf-8") as f:
                    raw = f.read().strip()
            finally:
                if os.path.isfile(out_path):
                    os.unlink(out_path)

            if raw:
                try:
                    results = json.loads(raw)
                    for site, data in results.items():
                        if data.get("status") == "Claimed":
                            url = data.get("url", "")
                            leaks.append(
                                RawLeak(
                                    text=f"Username '{address}' found on {site}: {url}",
                                    source_name="sherlock",
                                    source_url=url,
                                )
                            )
                except json.JSONDecodeError:
                    text = raw
                    if text.strip():
                        leaks.append(
                            RawLeak(
                                text=f"Username '{address}' found on unknown source",
                                source_name="sherlock",
                                source_url="",
                            )
                        )
        except asyncio.TimeoutError:
            logger.debug("Sherlock: timeout for '%s'", address)
        except Exception as exc:
            logger.debug("Sherlock error: %s", exc)

        return leaks
