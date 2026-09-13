"""Carved verbatim out of ``src/modules/deep_scan/free_intel_adapter.py`` — statements moved, no logic changed."""

from __future__ import annotations

from . import free_intel_adapter as _facade
from .free_intel_adapter import (
    AccessTier,
    ScanResult,
)


async def _run_bts_intel(target: str) -> ScanResult | None:
    """Run BTS tower intelligence on a phone number."""
    from src.modules.free_intel.bts_intel import BTSIntel

    scanner = BTSIntel()
    try:
        phone_info = await scanner.analyze_phone(target)
    except Exception as exc:
        _facade.logger.warning("bts_intel analyze_phone failed: %s", exc)
        return None

    if not phone_info:
        return None

    findings: list[_facade.Finding] = []

    if phone_info.operator:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_bts",
                title=f"Mobile operator: {phone_info.operator}",
                description=f"Phone {target} identified as {phone_info.operator} (MCC={phone_info.mcc}, MNC={phone_info.mnc})",
                severity=_facade.Severity.INFO,
                raw_data={
                    "phone": target,
                    "operator": phone_info.operator,
                    "mnc": phone_info.mnc,
                    "mcc": phone_info.mcc,
                    "country": phone_info.country,
                },
                confidence=0.7,
                tags=["phone", "operator", "bts"],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-bts-{_facade.uuid.uuid4().hex[:8]}",
        module="free_bts",
        target=target,
        status="ok",
        findings=findings,
        metadata={
            "operator": phone_info.operator,
        },
    )


async def _run_pddikti_intel(target: str) -> ScanResult | None:
    """Run PDDIKTI Indonesian student database search on a name."""
    from src.modules.free_intel.pddikti_intel import PDDIKTIIntel

    scanner = PDDIKTIIntel()
    try:
        records = await scanner.search(target)
    except Exception as exc:
        _facade.logger.warning("pddikti_intel search failed: %s", exc)
        return None

    if not records:
        return None

    findings: list[_facade.Finding] = []
    for rec in records:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_pddikti",
                title=f"PDDIKTI: {rec.name} at {rec.university}",
                description=f"Student record at {rec.university} — {rec.major or 'Unknown major'}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "name": rec.name,
                    "university": rec.university,
                    "major": rec.major,
                    "student_id": rec.student_id,
                },
                confidence=0.5,
                tags=["pddikti", "education", "indonesia"],
            )
        )

    return _facade.ScanResult(
        scan_id=f"free-pddikti-{_facade.uuid.uuid4().hex[:8]}",
        module="free_pddikti",
        target=target,
        status="ok",
        findings=findings,
        metadata={"record_count": len(records)},
    )


async def _run_pandi_whois_intel(target: str) -> ScanResult | None:
    """Run PANDI RDAP lookup on a .id domain."""
    from src.modules.free_intel.pandi_whois_intel import PandiWhoisIntel

    scanner = PandiWhoisIntel()
    try:
        record = await scanner.lookup(target)
    except Exception as exc:
        _facade.logger.warning("pandi_whois_intel lookup failed: %s", exc)
        return None

    if record is None:
        return None

    findings: list[_facade.Finding] = []
    if record.registrant_org or record.registrant_name:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_pandi_whois",
                title=f".id registrant: {record.registrant_org or record.registrant_name}",
                description=f"PANDI registry record for {record.domain}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "domain": record.domain,
                    "registrant_org": record.registrant_org,
                    "registrant_name": record.registrant_name,
                    "created": record.created,
                    "expires": record.expires,
                    "nameservers": record.nameservers,
                },
                confidence=0.85,
                tags=["pandi", "whois", "rdap", "indonesia", "domain"],
            )
        )
    if record.nameservers:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_pandi_whois",
                title=f"Nameservers: {', '.join(record.nameservers[:4])}",
                description=f"NS records for {record.domain} (PANDI registry)",
                severity=_facade.Severity.INFO,
                raw_data={"nameservers": record.nameservers, "domain": record.domain},
                confidence=0.9,
                tags=["pandi", "whois", "dns"],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-pandi-{_facade.uuid.uuid4().hex[:8]}",
        module="free_pandi_whois",
        target=target,
        status="ok",
        findings=findings,
        metadata={
            "created": record.created,
            "expires": record.expires,
            "status": record.status,
        },
    )


async def _run_data_go_id_intel(target: str) -> ScanResult | None:
    """Run data.go.id government open-data search on a keyword."""
    from src.modules.free_intel.data_go_id_intel import DataGoIdIntel

    scanner = DataGoIdIntel()
    try:
        datasets = await scanner.search_datasets(target)
    except Exception as exc:
        _facade.logger.warning("data_go_id_intel search failed: %s", exc)
        return None

    if not datasets:
        return None

    findings: list[_facade.Finding] = []
    for ds in datasets:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_data_go_id",
                title=f"Dataset: {ds['title'][:90]}",
                description="Public government dataset on data.go.id"
                + (f" — {ds['organization']}" if ds.get("organization") else ""),
                severity=_facade.Severity.INFO,
                raw_data={"title": ds["title"], "organization": ds.get("organization", "")},
                confidence=0.6,
                tags=["data_go_id", "open_data", "indonesia", "government"],
            )
        )

    return _facade.ScanResult(
        scan_id=f"free-data-go-id-{_facade.uuid.uuid4().hex[:8]}",
        module="free_data_go_id",
        target=target,
        status="ok",
        findings=findings,
        metadata={"dataset_count": len(datasets)},
    )


async def _run_tech_jobs_intel(target: str) -> ScanResult | None:
    """Run tech jobs profile search on a name."""
    from src.modules.free_intel.tech_jobs_intel import TechJobsIntel

    scanner = TechJobsIntel()
    try:
        profiles = await scanner.search(target)
    except Exception as exc:
        _facade.logger.warning("tech_jobs_intel search failed: %s", exc)
        return None

    if not profiles:
        return None

    findings: list[_facade.Finding] = []
    for prof in profiles:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_tech_jobs",
                title=f"Tech job profile on {prof.platform}",
                description=f"Found profile for {target} on {prof.platform}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "platform": prof.platform,
                    "url": prof.url,
                    "snippets": prof.snippets[:3] if prof.snippets else [],
                },
                confidence=0.5,
                tags=["jobs", prof.platform, "profile"],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-tech_jobs-{_facade.uuid.uuid4().hex[:8]}",
        module="free_tech_jobs",
        target=target,
        status="ok",
        findings=findings,
        metadata={"profile_count": len(profiles)},
    )


async def _run_whatsapp_check(target: str) -> ScanResult | None:
    """Run WhatsApp presence check on a phone number."""
    from src.modules.free_intel.whatsapp_telegram_check import MessagingIntel

    scanner = MessagingIntel()
    try:
        registered = await scanner.check_whatsapp(target)
    except Exception as exc:
        _facade.logger.warning("whatsapp_check failed: %s", exc)
        return None

    if registered is None:
        return None

    findings = [
        _facade.Finding(
            id=f"find-{_facade.uuid.uuid4().hex[:8]}",
            module="free_whatsapp",
            title=f"WhatsApp: {'registered' if registered else 'not found'}",
            description=f"WhatsApp presence check for {target}: {'registered' if registered else 'not found'}",
            severity=_facade.Severity.INFO,
            raw_data={"phone": target, "whatsapp_registered": registered},
            confidence=0.7,
            tags=["whatsapp", "messaging", "phone"],
        )
    ]

    return _facade.ScanResult(
        scan_id=f"free-whatsapp-{_facade.uuid.uuid4().hex[:8]}",
        module="free_whatsapp",
        target=target,
        status="ok",
        findings=findings,
        metadata={"whatsapp": registered},
    )


async def _run_telegram_check(target: str) -> ScanResult | None:
    """Run Telegram username presence check."""
    from src.modules.free_intel.whatsapp_telegram_check import MessagingIntel

    scanner = MessagingIntel()
    try:
        exists = await scanner.check_telegram(target)
    except Exception as exc:
        _facade.logger.warning("telegram_check failed: %s", exc)
        return None

    if exists is None:
        return None

    findings = [
        _facade.Finding(
            id=f"find-{_facade.uuid.uuid4().hex[:8]}",
            module="free_telegram",
            title=f"Telegram: {'exists' if exists else 'not found'}",
            description=f"Telegram presence check for @{target}: {'exists' if exists else 'not found'}",
            severity=_facade.Severity.INFO,
            raw_data={"username": target, "telegram_exists": exists},
            confidence=0.7,
            tags=["telegram", "messaging", "username"],
        )
    ]

    return _facade.ScanResult(
        scan_id=f"free-telegram-{_facade.uuid.uuid4().hex[:8]}",
        module="free_telegram",
        target=target,
        status="ok",
        findings=findings,
        metadata={"telegram": exists},
    )


async def run_free_intel_scan(
    module_name: str,
    target: str,
    requester: str = "unknown",
    requester_tier: AccessTier = AccessTier.ADMIN,
) -> ScanResult | None:
    """Run a single free intel module scan and return a structured ScanResult.

    Args:
        module_name: Module key from _FREE_INTEL_DISPATCH (e.g. 'social_dorks_intel')
        target: Search target string (name, email, or URL).
        requester: Caller identity for the audit trail.
        requester_tier: Caller's access tier for the RBAC gate.

    Returns:
        ScanResult with findings, or None on failure/no data.

    Compliance: RBAC (min-tier) and ToS (rate ceiling) gates are enforced
    here for free-intel modules — same Layer 3 guarantees as the
    breach/leak source adapter path.

    """
    entry = _facade._FREE_INTEL_DISPATCH.get(module_name)
    if not entry:
        _facade.logger.warning("Unknown free intel module: %s", module_name)
        return None

    # RBAC gate — tier must be at least the source's min_tier.
    if not _facade.source_allows_tier(module_name, requester_tier):
        _facade.record_audit(
            source=module_name,
            target=target,
            requester=requester,
            outcome="blocked",
            legal_basis=_facade.get_compliance(module_name).legal_basis.value,
        )
        _facade.logger.warning(
            "Blocked free intel %s for '%s': requester tier %s below required %s",
            module_name,
            target,
            requester_tier.name,
            _facade.get_compliance(module_name).min_tier.name,
        )
        return None

    # ToS guard — respect the platform's documented rate ceiling.
    if not _facade.tos_allows(module_name):
        _facade.record_audit(
            source=module_name,
            target=target,
            requester=requester,
            outcome="throttled",
            legal_basis=_facade.get_compliance(module_name).legal_basis.value,
        )
        _facade.logger.warning("Throttled free intel %s for '%s': ToS rate ceiling hit", module_name, target)
        return None

    label, _, handler = entry
    _facade.logger.debug("Running free intel %s on '%s'", label, target)
    try:
        scan_result = await handler(target)
    except Exception as exc:
        _facade.logger.warning("Free intel %s error for '%s': %s", label, target, exc)
        _facade.record_audit(
            source=module_name,
            target=target,
            requester=requester,
            outcome="error",
            legal_basis=_facade.get_compliance(module_name).legal_basis.value,
        )
        return None
    if scan_result is None:
        _facade.record_audit(
            source=module_name,
            target=target,
            requester=requester,
            outcome="empty",
            legal_basis=_facade.get_compliance(module_name).legal_basis.value,
        )
    else:
        _facade.record_audit(
            source=module_name,
            target=target,
            requester=requester,
            outcome="ok",
            findings_count=len(scan_result.findings),
            legal_basis=_facade.get_compliance(module_name).legal_basis.value,
        )
    return scan_result


def list_free_intel_modules() -> list[str]:
    """Return list of registered free intel module names."""
    return list(_facade._FREE_INTEL_DISPATCH.keys())
