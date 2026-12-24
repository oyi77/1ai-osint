"""Scheduled Deep Scan runner for automated background recurring intelligence gathering."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from src.core.config import Settings
from src.modules.entity_intel.db import EntityIntelDB
from src.modules.monitoring.alerter import AlertDispatcher
from src.modules.monitoring.change_detector import ChangeDetector
from src.modules.monitoring.telegram_alerter import TelegramAlerter
from src.modules.monitoring.webhook_alerter import WebhookAlerter

logger = logging.getLogger(__name__)


class ScheduledScanRunner:
    """Manages scheduled deep scans for watchlist targets with automated change detection and alerting."""

    def __init__(self, db: Optional[EntityIntelDB] = None):
        self.db = db or EntityIntelDB()
        self.root = Settings().project_root / "investigations" / "watchlist"
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "index.json"
        self.detector = ChangeDetector()
        self.dispatcher = AlertDispatcher()
        self.dispatcher.register_channel("telegram", TelegramAlerter())
        self.dispatcher.register_channel("webhook", WebhookAlerter())

    def load_watchlist(self) -> dict[str, Any]:
        """Load watchlist targets index."""
        if self.index_path.exists():
            try:
                return json.loads(self.index_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                return {}
        return {}

    async def run_single_target(self, target: str) -> dict[str, Any]:
        """Execute a deep scan on a target, compare with snapshot, and dispatch alerts."""
        from src.modules.deep_scan.engine import DeepScanEngine

        logger.info("Starting scheduled scan for target: %s", target)
        engine = DeepScanEngine(fast=True)
        report = await engine.scan(target)

        current_dict = report.model_dump(mode="json") if hasattr(report, "model_dump") else {"raw": str(report)}
        previous_dict = self.db.get_snapshot(target)

        events = self.detector.detect_changes(previous_dict, current_dict, target=target)
        sent_count = self.dispatcher.dispatch(events)

        self.db.save_snapshot(target, current_dict)
        logger.info(
            "Completed scheduled scan for %s: %d change events detected, %d alerts sent.",
            target,
            len(events),
            sent_count,
        )
        return {
            "target": target,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "events_detected": len(events),
            "alerts_sent": sent_count,
        }

    async def run_all_scheduled(self) -> list[dict[str, Any]]:
        """Run scheduled scans for all active watchlist targets."""
        watchlist = self.load_watchlist()
        results = []
        for target_key, info in watchlist.items():
            target_val = info.get("target", target_key)
            try:
                res = await self.run_single_target(target_val)
                results.append(res)
            except Exception as exc:
                logger.error("Scheduled scan failed for target %s: %s", target_val, exc)
                results.append({"target": target_val, "error": str(exc)})
        return results
