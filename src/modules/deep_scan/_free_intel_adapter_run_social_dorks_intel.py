"""Carved verbatim out of ``src/modules/deep_scan/free_intel_adapter.py`` — statements moved, no logic changed."""

from __future__ import annotations

from . import free_intel_adapter as _facade
from .free_intel_adapter import (
    ScanResult,
)


async def _run_social_dorks_intel(target: str) -> ScanResult | None:
    """Run social dorks intel on a name and return findings."""
    from src.modules.free_intel.social_dorks_intel import SocialDorksIntel

    scanner = SocialDorksIntel()
    try:
        result = await scanner.search(target)
    except Exception as exc:
        _facade.logger.warning("social_dorks_intel search failed: %s", exc)
        return None

    if not result.results:
        if result.blocked_msg:
            _facade.logger.warning("social_dorks_intel: %s", result.blocked_msg)
        return None

    findings: list[_facade.Finding] = []
    for r in result.results:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_social_dorks",
                title=f"Social handle: {r.username} on {r.platform}",
                description=f"Found via search engine dorking ({r.platform})",
                severity=_facade.Severity.INFO,
                raw_data={
                    "platform": r.platform,
                    "username": r.username,
                    "url": r.url,
                    "snippet": r.snippet,
                },
                confidence=0.4,
                tags=["social", "handle", r.platform],
            )
        )

    return _facade.ScanResult(
        scan_id=f"free-social_dorks-{_facade.uuid.uuid4().hex[:8]}",
        module="free_social_dorks",
        target=target,
        status="ok",
        findings=findings,
        metadata={
            "blocked_msg": result.blocked_msg,
            "count": len(result.results),
        },
    )


async def _run_gravatar_intel(target: str) -> ScanResult | None:
    """Run Gravatar lookup on an email and return findings."""
    from src.modules.free_intel.gravatar_intel import GravatarIntel

    scanner = GravatarIntel()
    try:
        profile = await scanner.lookup(target)
    except Exception as exc:
        _facade.logger.warning("gravatar_intel lookup failed: %s", exc)
        return None

    if not profile:
        return None

    findings: list[_facade.Finding] = []
    if profile.display_name:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_gravatar",
                title=f"Gravatar: {profile.display_name}",
                description="Display name from Gravatar profile",
                severity=_facade.Severity.INFO,
                raw_data={
                    "email_hash": profile.email_hash,
                    "display_name": profile.display_name,
                    "profile_url": profile.profile_url,
                    "photo_url": profile.photo_url,
                    "about_me": profile.about_me,
                    "current_location": profile.current_location,
                },
                confidence=0.6,
                tags=["gravatar", "profile"],
            )
        )

    for account in profile.verified_accounts:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_gravatar",
                title=f"Gravatar verified: {account.get('username', '?')} on {account.get('domain', '?')}",
                description="Verified account linked from Gravatar",
                severity=_facade.Severity.INFO,
                raw_data={
                    "domain": account.get("domain", ""),
                    "url": account.get("url", ""),
                    "username": account.get("username", ""),
                },
                confidence=0.7,
                tags=["gravatar", "verified", account.get("domain", "")],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-gravatar-{_facade.uuid.uuid4().hex[:8]}",
        module="free_gravatar",
        target=target,
        status="ok",
        findings=findings,
    )


async def _run_wayback_intel(target: str) -> ScanResult | None:
    """Run Wayback Machine snapshot finder on a URL and return findings."""
    from src.modules.free_intel.wayback_intel import WaybackIntel

    scanner = WaybackIntel()
    try:
        snapshots = await scanner.find_snapshots(target, limit=10)
    except Exception as exc:
        _facade.logger.warning("wayback_intel find_snapshots failed: %s", exc)
        return None

    if not snapshots:
        return None

    findings: list[_facade.Finding] = []
    for snap in snapshots:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_wayback",
                title=f"Wayback snapshot: {snap.url}",
                description=f"Archived at {snap.timestamp}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "url": snap.url,
                    "timestamp": snap.timestamp,
                    "archive_url": snap.archive_url,
                },
                confidence=0.8,
                tags=["wayback", "archive", "historical"],
            )
        )

    return _facade.ScanResult(
        scan_id=f"free-wayback-{_facade.uuid.uuid4().hex[:8]}",
        module="free_wayback",
        target=target,
        status="ok",
        findings=findings,
        metadata={"count": len(snapshots)},
    )


async def _run_github_intel(target: str) -> ScanResult | None:
    """Run GitHub intel extraction on a username."""
    from src.modules.free_intel.github_intel import GitHubIntel

    scanner = GitHubIntel()
    try:
        profile = await scanner.extract(target)
    except Exception as exc:
        _facade.logger.warning("github_intel extract failed: %s", exc)
        return None

    if not profile:
        return None

    findings: list[_facade.Finding] = []

    if profile.full_name:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_github",
                title=f"GitHub user: {profile.full_name}",
                description=f"GitHub profile for {target} — {profile.full_name}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "username": profile.username,
                    "full_name": profile.full_name,
                    "email": profile.email,
                    "company": profile.company,
                    "location": profile.location,
                    "bio": profile.bio,
                    "blog": profile.blog,
                    "twitter_username": profile.twitter_username,
                    "avatar_url": profile.avatar_url,
                    "public_repos": profile.public_repos,
                    "followers": profile.followers,
                    "following": profile.following,
                    "created_at": profile.created_at,
                },
                confidence=0.8,
                tags=["github", "profile", "code"],
            )
        )

    for email in profile.commit_emails:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_github",
                title=f"GitHub commit email: {email}",
                description=f"Email found in public commits for {target}",
                severity=_facade.Severity.INFO,
                raw_data={"email": email, "username": target},
                confidence=0.7,
                tags=["github", "email", "commit"],
            )
        )

    for repo in profile.repo_names:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_github",
                title=f"GitHub repo: {repo}",
                description=f"Public repository by {target}",
                severity=_facade.Severity.INFO,
                raw_data={"repo": repo, "username": target},
                confidence=0.8,
                tags=["github", "repo"],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-github-{_facade.uuid.uuid4().hex[:8]}",
        module="free_github",
        target=target,
        status="ok",
        findings=findings,
        metadata={"commit_email_count": len(profile.commit_emails), "repo_count": len(profile.repo_names)},
    )


async def _run_google_dork_intel(target: str) -> ScanResult | None:
    """Run Google dork search on a name."""
    from src.modules.free_intel.google_dork_intel import GoogleDorkIntel

    scanner = GoogleDorkIntel()
    try:
        result = await scanner.search(target)
    except Exception as exc:
        _facade.logger.warning("google_dork_intel search failed: %s", exc)
        return None

    if not result or not result.snippets:
        return None

    findings: list[_facade.Finding] = []

    for email in result.extracted_emails:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_google_dork",
                title=f"Dorked email: {email}",
                description=f"Email address found via search engine dorking for {target}",
                severity=_facade.Severity.INFO,
                raw_data={"email": email, "target": target},
                confidence=0.5,
                tags=["dork", "email", "pii"],
            )
        )

    for phone in result.extracted_phones:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_google_dork",
                title=f"Dorked phone: {phone}",
                description=f"Phone number found via search engine dorking for {target}",
                severity=_facade.Severity.INFO,
                raw_data={"phone": phone, "target": target},
                confidence=0.5,
                tags=["dork", "phone", "pii"],
            )
        )

    for url in result.linkedin_urls:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_google_dork",
                title=f"Dorked LinkedIn: {url}",
                description=f"LinkedIn profile found via search engine dorking for {target}",
                severity=_facade.Severity.INFO,
                raw_data={"url": url, "target": target},
                confidence=0.6,
                tags=["dork", "linkedin", "profile"],
            )
        )

    for url in result.pdf_urls:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_google_dork",
                title=f"Dorked PDF/CV: {url}",
                description=f"PDF document found via search engine dorking for {target}",
                severity=_facade.Severity.INFO,
                raw_data={"url": url, "target": target},
                confidence=0.6,
                tags=["dork", "pdf", "cv"],
            )
        )

    if result.urls or result.snippets:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_google_dork",
                title=f"Dork results: {len(result.urls)} URLs found",
                description=f"Found {len(result.urls)} URLs, {len(result.extracted_emails)} emails, {len(result.extracted_phones)} phones via search engine dorking for {target}",
                severity=_facade.Severity.INFO,
                raw_data={
                    "urls": result.urls[:10],
                    "snippets": result.snippets[:40],
                    "extracted_emails": result.extracted_emails,
                    "extracted_phones": result.extracted_phones,
                    "linkedin_urls": result.linkedin_urls,
                    "pdf_urls": result.pdf_urls,
                    "target": target,
                },
                confidence=0.5,
                tags=["dork", "urls", "pii"],
            )
        )

    if not findings:
        return None

    return _facade.ScanResult(
        scan_id=f"free-google_dork-{_facade.uuid.uuid4().hex[:8]}",
        module="free_google_dork",
        target=target,
        status="ok",
        findings=findings,
        metadata={
            "url_count": len(result.urls),
            "email_count": len(result.extracted_emails),
            "phone_count": len(result.extracted_phones),
            "linkedin_count": len(result.linkedin_urls),
            "pdf_count": len(result.pdf_urls),
        },
    )


async def _run_hibp_free(target: str) -> ScanResult | None:
    """Run HIBP free breach check on an email."""
    from src.modules.free_intel.hibp_free import HIBPIntel

    scanner = HIBPIntel()
    try:
        breaches = await scanner.check_email(target)
    except Exception as exc:
        _facade.logger.warning("hibp_free check_email failed: %s", exc)
        return None

    if not breaches:
        return None

    findings: list[_facade.Finding] = []
    for breach in breaches:
        findings.append(
            _facade.Finding(
                id=f"find-{_facade.uuid.uuid4().hex[:8]}",
                module="free_hibp",
                title=f"Breach: {breach.name}",
                description=f"{breach.description or 'No description'}"[:200],
                severity=_facade.Severity.MEDIUM,
                raw_data={
                    "breach_name": breach.name,
                    "domain": breach.domain,
                    "breach_date": breach.breach_date,
                    "data_classes": breach.data_classes,
                    "pwn_count": breach.pwn_count,
                    "is_verified": breach.is_verified,
                },
                confidence=0.8,
                tags=["breach", "leak", "hibp"],
            )
        )

    return _facade.ScanResult(
        scan_id=f"free-hibp-{_facade.uuid.uuid4().hex[:8]}",
        module="free_hibp",
        target=target,
        status="ok",
        findings=findings,
        metadata={"breach_count": len(breaches)},
    )
