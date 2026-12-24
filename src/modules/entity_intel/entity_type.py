"""Entity types and automatic identifier classification."""

from __future__ import annotations

import re
from enum import Enum
from typing import Tuple

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,16}$")
CRYPTO_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
CRYPTO_BTC_RE = re.compile(r"^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,39})$")
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


class EntityType(str, Enum):
    """Supported entity types in the unified entity intel platform."""

    PHONE = "phone"
    EMAIL = "email"
    USERNAME = "username"
    DOMAIN = "domain"
    CRYPTO = "crypto_address"
    UNKNOWN = "unknown"


def detect_entity_type(identifier: str) -> EntityType:
    """Classify raw identifier string into an EntityType."""
    val = identifier.strip()
    if not val:
        return EntityType.UNKNOWN

    if EMAIL_RE.match(val):
        return EntityType.EMAIL

    clean_digits = re.sub(r"[\s\(\)\-]", "", val)
    if PHONE_RE.match(clean_digits):
        return EntityType.PHONE

    if CRYPTO_ETH_RE.match(val) or CRYPTO_BTC_RE.match(val):
        return EntityType.CRYPTO

    if DOMAIN_RE.match(val) and not val.startswith("@"):
        return EntityType.DOMAIN

    # Default to username / handle
    return EntityType.USERNAME


def normalize_identifier(identifier: str, etype: EntityType | None = None) -> Tuple[EntityType, str]:
    """Normalize identifier for deterministic deduplication."""
    val = identifier.strip()
    if etype is None or etype == EntityType.UNKNOWN:
        etype = detect_entity_type(val)

    if etype == EntityType.EMAIL:
        return etype, val.lower()

    if etype == EntityType.PHONE:
        cleaned = re.sub(r"[\s\(\)\-]", "", val)
        if not cleaned.startswith("+"):
            cleaned = "+" + cleaned
        return etype, cleaned

    if etype == EntityType.CRYPTO:
        return etype, val.lower() if val.startswith("0x") else val

    if etype == EntityType.DOMAIN:
        return etype, val.lower().rstrip(".")

    if etype == EntityType.USERNAME:
        return etype, val.lstrip("@").lower()

    return etype, val
