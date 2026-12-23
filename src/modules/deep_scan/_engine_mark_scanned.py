"""Methods carved verbatim out of ``src/modules/deep_scan/engine.py``."""

from __future__ import annotations

from . import engine as _facade
from ._engine_attrs import DeepScanEngineAttrs
from .engine import (
    DeepScanResult,
    Identifier,
)


class DeepScanEngineMixin3(DeepScanEngineAttrs):
    def _mark_scanned(self, mod_name: str, target: str) -> None:
        """Record a successfully (or permanently) processed module+target pair."""
        self._scanned_pairs.add((mod_name, target.strip().lower()))

    @staticmethod
    def _dedup_findings(result: DeepScanResult) -> None:
        """Collapse duplicate findings (same module + entity type + value + location).

        Keeps the first occurrence and merges severity (highest wins),
        confidence (max) and tags.
        """
        severity_rank = {
            _facade.Severity.CRITICAL: 4,
            _facade.Severity.HIGH: 3,
            _facade.Severity.MEDIUM: 2,
            _facade.Severity.LOW: 1,
            _facade.Severity.INFO: 0,
        }
        seen: dict[tuple[str, str, str, str], _facade.Finding] = {}
        for finding in result.findings:
            raw = finding.raw_data or {}
            type_: str = "title"
            value: str = finding.title.lower()
            for field in ("email", "username", "phone", "nik", "domain", "ip_address", "crypto_address"):
                v = raw.get(field)
                if isinstance(v, str) and v:
                    type_ = field
                    value = v.lower()
                    break
            loc_parts = []
            for loc_field in ("path", "line", "url"):
                v = raw.get(loc_field)
                if v is not None:
                    loc_parts.append(str(v))
                    break
            loc = loc_parts[0] if loc_parts else ""
            key = (finding.module, type_, value, loc)
            prev = seen.get(key)
            if prev is None:
                seen[key] = finding
                continue
            if severity_rank.get(finding.severity, 0) > severity_rank.get(prev.severity, 0):
                prev.severity = finding.severity
            if finding.confidence and finding.confidence > (prev.confidence or 0):
                prev.confidence = finding.confidence
            for tag in finding.tags or []:
                if tag not in (prev.tags or []):
                    prev.tags.append(tag)
        result.findings = list(seen.values())

    def _initial_targets(self, target: str, result: DeepScanResult) -> set[str]:
        out: set[str] = {target}
        for ident in result.identifiers:
            if ident.id_type == _facade.IdentifierType.USERNAME and ident.confidence >= 0.65:
                out.add(ident.value)
        return out

    def _cap_targets(self, targets: set[str]) -> set[str]:
        if len(targets) <= self.max_targets_per_iteration:
            return targets
        # Prefer emails and handles over raw display names
        ranked = sorted(
            targets,
            key=lambda t: (
                0 if "@" in t else 1,
                0 if " " not in t else 2,
                len(t),
            ),
        )
        return set(ranked[: self.max_targets_per_iteration])

    @staticmethod
    def _detect_identifier(value: str, source: str) -> Identifier | None:
        """Auto-detect the type of an identifier."""
        import re

        value = value.strip()

        if not value:
            return None

        # Email
        if re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", value):
            return _facade.Identifier(value=value.lower(), id_type=_facade.IdentifierType.EMAIL, source=source)

        # Phone
        if re.match(r"^[\+]?[0-9]{7,15}$", re.sub(r"[\s\-\.\(\)]", "", value)):
            return _facade.Identifier(value=value, id_type=_facade.IdentifierType.PHONE, source=source)

        # Ethereum address
        if re.match(r"^0x[0-9a-fA-F]{40}$", value):
            return _facade.Identifier(
                value=value,
                id_type=_facade.IdentifierType.CRYPTO_ADDRESS,
                source=source,
                metadata={"chain": "ethereum"},
            )

        # Bitcoin address
        if re.match(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$", value):
            return _facade.Identifier(
                value=value,
                id_type=_facade.IdentifierType.CRYPTO_ADDRESS,
                source=source,
                metadata={"chain": "bitcoin"},
            )

        # IP address
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", value):
            return _facade.Identifier(value=value, id_type=_facade.IdentifierType.IP, source=source)

        # Domain
        if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", value):
            return _facade.Identifier(value=value.lower(), id_type=_facade.IdentifierType.DOMAIN, source=source)

        # NIK (16 digits, structurally valid province/city digits)
        if re.match(r"^\d{16}$", value) and _facade._is_valid_nik(value):
            return _facade.Identifier(value=value, id_type=_facade.IdentifierType.NIK, source=source)

        # Default to username
        if re.match(r"^[a-zA-Z0-9_.-]{3,50}$", value):
            return _facade.Identifier(value=value, id_type=_facade.IdentifierType.USERNAME, source=source)

        # Default to name
        return _facade.Identifier(value=value, id_type=_facade.IdentifierType.NAME, source=source)
