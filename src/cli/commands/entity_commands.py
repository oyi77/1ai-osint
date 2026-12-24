"""Unified Entity Intelligence commands for querying and exploring the entity DB."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from src.modules.entity_intel.db import EntityIntelDB
from src.modules.entity_intel.dossier import DossierGenerator
from src.modules.entity_intel.entity_type import detect_entity_type

from ..app import app


@app.command("intel")
def intel_query(
    identifier: str = typer.Argument(..., help="Target identifier (phone, email, username, domain, crypto address)"),
    db_path: str = typer.Option("", help="Optional path to entity_intel.db"),
) -> None:
    """Query the unified entity intelligence database for observations and links."""
    db = EntityIntelDB(db_path if db_path else None)
    etype = detect_entity_type(identifier)
    record = db.get_entity_record(identifier)

    if not record or not record.observations:
        typer.echo(f"No intelligence records found for {identifier!r} (type: {etype.value})")
        raise typer.Exit(0)

    typer.echo(f"=== Entity Intelligence: {identifier} ===")
    typer.echo(f"Entity ID: {record.entity_id} | Type: {record.entity_type.value}")
    typer.echo(f"First Seen: {record.first_seen} | Last Seen: {record.last_seen}")
    typer.echo(f"Total Observations: {len(record.observations)} | Links: {len(record.links)}")
    typer.echo("-" * 50)

    for i, obs in enumerate(record.observations, 1):
        typer.echo(f"[{i}] Source: {obs.source} (Confidence: {obs.confidence}, Fetched: {obs.fetched_at})")
        typer.echo(f"    Data: {json.dumps(obs.data, ensure_ascii=False)}")

    if record.links:
        typer.echo("-" * 50)
        typer.echo("Connected Entity Links:")
        for link in record.links:
            typer.echo(f"  - {link.link_type} -> {link.target_entity} (module: {link.source_module}, conf: {link.confidence})")


@app.command("dossier")
def dossier_cmd(
    identifier: str = typer.Argument(..., help="Target identifier (phone, email, username, domain, crypto address)"),
    format: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown, json"),
    output: str = typer.Option("", "--output", "-o", help="Optional file path to save dossier"),
    db_path: str = typer.Option("", help="Optional path to entity_intel.db"),
    ai: bool = typer.Option(False, "--ai", help="Enrich executive summary with AI analysis via OmniRoute"),
) -> None:
    """Generate a unified intelligence dossier combining all sources and entity links."""
    import asyncio

    db = EntityIntelDB(db_path if db_path else None)
    generator = DossierGenerator(db)
    report = generator.generate(identifier)
    if ai:
        report = asyncio.run(generator.enrich_with_ai(report))

    if format.lower() == "json":
        content = report.model_dump_json(indent=2)
    else:
        content = generator.render_markdown(report)

    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        typer.echo(f"Dossier written to {out_path}")
    else:
        typer.echo(content)
