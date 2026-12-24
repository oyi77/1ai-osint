"""Telegram Alerter for real-time OSINT change event dispatch via Telegram Bot API."""

from __future__ import annotations

import logging
import os
from typing import Optional

import httpx

from src.modules.monitoring.alerter import BaseAlerter
from src.modules.monitoring.models import ChangeEvent

logger = logging.getLogger(__name__)


class TelegramAlerter(BaseAlerter):
    """Deliver change alerts to a Telegram chat or channel via Bot API."""

    def __init__(
        self,
        bot_token: Optional[str] = None,
        chat_id: Optional[str] = None,
        dedup_window_minutes: int = 60,
    ):
        super().__init__(dedup_window_minutes)
        self.bot_token = bot_token or os.getenv("TELEGRAM_BOT_TOKEN", "")
        self.chat_id = chat_id or os.getenv("TELEGRAM_CHAT_ID", "")

    def _deliver(self, event: ChangeEvent, formatted: str) -> None:
        if not self.bot_token or not self.chat_id:
            logger.debug("TelegramAlerter: TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured, skipping delivery")
            return

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": f"🚨 *1ai-osint Alert*\n\n{formatted}",
            "parse_mode": "Markdown",
        }

        try:
            response = httpx.post(url, json=payload, timeout=10.0)
            if response.status_code != 200:
                logger.error("Telegram API error status %s: %s", response.status_code, response.text)
        except Exception as exc:
            logger.error("Telegram delivery failed: %s", exc)
