"""Monitor command — continuously monitor identities for new connections and leaks."""

from __future__ import annotations

import asyncio
import hashlib

import typer

from ..app import app


@app.command("watch")
def watch_cmd(
    target: str = typer.Argument(..., help="Identifier or name to add to monitoring watchlist"),
    target_type: str = typer.Option("username", help="Target type (username, email, phone, domain, crypto)"),
    interval: int = typer.Option(24, help="Check interval in hours"),
    tags: str = typer.Option("", help="Comma-separated tags"),
) -> None:
    """Add a target to the persistent monitoring watchlist."""
    from src.modules.monitoring.watchlist import WatchlistManager
    manager = WatchlistManager()
    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    target_obj = manager.add_target(
        target=target,
        target_type=target_type,
        tags=tag_list,
        interval_hours=interval,
    )
    typer.echo(f"Added target {target_obj.target} ({target_obj.target_type}) to watchlist (every {target_obj.interval_hours}h)")


@app.command("monitor-check")
def monitor_check_cmd(
    target: str = typer.Argument(..., help="Target identifier to check against entity intel DB"),
    telegram: bool = typer.Option(False, help="Dispatch alerts via Telegram"),
    webhook: bool = typer.Option(False, help="Dispatch alerts via webhook"),
) -> None:
    """Run a monitoring check, compare snapshots using ChangeDetector, and dispatch alerts."""
    from src.modules.entity_intel.db import EntityIntelDB
    from src.modules.entity_intel.dossier import DossierGenerator
    from src.modules.monitoring.alerter import AlertDispatcher
    from src.modules.monitoring.change_detector import ChangeDetector
    from src.modules.monitoring.telegram_alerter import TelegramAlerter
    from src.modules.monitoring.webhook_alerter import WebhookAlerter

    db = EntityIntelDB()
    generator = DossierGenerator(db)
    current_report = generator.generate(target)
    current_dict = current_report.model_dump(mode="json")

    previous_dict = db.get_snapshot(target)

    detector = ChangeDetector()
    events = detector.detect_changes(previous_dict, current_dict, target=target)

    dispatcher = AlertDispatcher()
    if telegram:
        from src.modules.monitoring.telegram_alerter import TelegramAlerter
        dispatcher.register_channel("telegram", TelegramAlerter())
    if webhook:
        from src.modules.monitoring.webhook_alerter import WebhookAlerter
        dispatcher.register_channel("webhook", WebhookAlerter())

    sent = dispatcher.dispatch(events)
    typer.echo(f"Monitor check complete for {target}: {len(events)} change event(s) detected, {sent} alert(s) dispatched.")

    db.save_snapshot(target, current_dict)


@app.command()
def monitor(
    target: str = typer.Argument(..., help="Identifier to monitor (email, username, crypto address)"),
    interval: int = typer.Option(300, help="Check interval in seconds"),
    sources: str = typer.Option("all", help="Comma-separated source names or 'all'"),
    telegram: bool = typer.Option(False, help="Send alerts via Telegram"),
) -> None:
    """Continuously monitor an identity for new connections and leaks (legacy streaming mode)."""

    async def _monitor() -> None:
        from src.core.compliance import min_tier_for, record_audit, source_allows_tier
        from src.core.rbac import AccessTier
        from src.modules.crypto.leak_finder.extractor import extract_keys
        from src.modules.sources import discover_sources

        typer.echo(f"Monitoring: {target} (interval: {interval}s)", err=True)

        src_map = discover_sources()
        if sources == "all":
            source_names = list(src_map.keys())
        else:
            source_names = [s.strip() for s in sources.split(",")]

        seen_leaks: set[str] = set()
        iteration = 0

        while True:
            iteration += 1
            typer.echo(f"\n--- Iteration {iteration} ---", err=True)

            new_leaks = 0
            new_keys = 0

            for name in source_names:
                cls = src_map.get(name)
                if not cls:
                    continue
                # RBAC tier gate (Layer 3): block sources the requester may not query.
                # Local CLI = trusted operator: always run at ADMIN tier (no interactive auth flow).
                if not source_allows_tier(name, AccessTier.ADMIN):
                    typer.echo(f"  [{name}] Blocked (requires tier {min_tier_for(name).name.lower()})", err=True)
                    record_audit(source=name, target=target, requester="cli_monitor", outcome="blocked")
                    continue
                try:
                    source = cls()
                    if hasattr(source, "search_for_address"):
                        leaks = await asyncio.wait_for(
                            source.search_for_address(target),
                            timeout=60,
                        )
                    else:
                        leaks = await asyncio.wait_for(
                            source.fetch_raw_leaks(),
                            timeout=60,
                        )

                    for leak in leaks:
                        # Dedup fingerprint only — not a security hash.
                        leak_hash = hashlib.sha1(
                            leak.text[:500].encode("utf-8", errors="replace"), usedforsecurity=False
                        ).hexdigest()
                        if leak_hash not in seen_leaks:
                            seen_leaks.add(leak_hash)
                            new_leaks += 1

                            keys = extract_keys(leak.text)
                            new_keys += len(keys)

                            typer.echo(f"  [{name}] New leak: {leak.source_url or leak.text[:80]}")

                            if telegram and keys:
                                from src.modules.monitoring.models import ChangeEvent, ChangeSeverity, ChangeType
                                from src.modules.monitoring.telegram_alerter import TelegramAlerter
                                alerter = TelegramAlerter()
                                import uuid
                                ev = ChangeEvent(
                                    event_id=f"evt-{uuid.uuid4().hex[:8]}",
                                    target=target,
                                    change_type=ChangeType.NEW_BREACH,
                                    severity=ChangeSeverity.HIGH,
                                    description=f"[{name}] {len(keys)} key(s) found: {leak.source_url or leak.text[:200]}",
                                    source_module=name,
                                )
                                alerter.send(ev)
                except asyncio.TimeoutError:
                    typer.echo(f"  [{name}] Timeout", err=True)
                except Exception as exc:
                    typer.echo(f"  [{name}] Error: {exc}", err=True)

            typer.echo(f"  Summary: {new_leaks} new leaks, {new_keys} new keys " f"(total seen: {len(seen_leaks)})")

            await asyncio.sleep(interval)

    asyncio.run(_monitor())
