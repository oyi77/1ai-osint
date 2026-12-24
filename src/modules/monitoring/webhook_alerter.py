"""Webhook Alerter for OSINT change event dispatch to n8n, Slack, or generic HTTP endpoints."""

from __future__ import annotations

import logging
import os
from typing import Optional

import httpx

from src.modules.monitoring.alerter import BaseAlerter
from src.modules.monitoring.models import ChangeEvent

logger = logging.getLogger(__name__)


class WebhookAlerter(BaseAlerter):
    """Deliver structured change alerts to a webhook URL (e.g. n8n workflow or Slack incoming webhook)."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        dedup_window_minutes: int = 60,
    ):
        super().__init__(dedup_window_minutes)
        self.webhook_url = webhook_url or os.getenv("OSINT_WEBHOOK_URL", "")

    def _deliver(self, event: ChangeEvent, formatted: str) -> None:
        if not self.webhook_url:
            logger.debug("WebhookAlerter: OSINT_WEBHOOK_URL not configured, skipping delivery")
            return

        payload = {
            "source": "1ai-osint",
            "event": event.model_dump(mode="json"),
            "formatted": formatted,
        }

        try:
            response = httpx.post(self.webhook_url, json=payload, timeout=10.0)
            if response.status_code >= 400:
                logger.error("Webhook endpoint returned status %s: %s", response.status_code, response.text)
        except Exception as exc:
            logger.error("Webhook delivery failed: %s", exc)
