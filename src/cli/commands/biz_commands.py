"""Business and Local Commercial Intelligence CLI command."""

from __future__ import annotations

import asyncio
import json
from typing import Optional

import typer

from src.cli.app import app
from src.modules.business_intel.tool import BusinessIntelTool
from src.modules.entity_intel.db import EntityIntelDB


@app.command("biz")
def business_intel_cmd(
    query: str = typer.Argument(..., help="Business query or category with location (e.g. 'coffee shop Jombang')"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="File to save output JSON"),
    db_path: Optional[str] = typer.Option(None, "--db-path", help="Path to entity_intel.db"),
) -> None:
    """Discover local commercial leads, phone numbers, and addresses."""
    typer.echo(f"Searching business leads for query: '{query}'...")
    db = EntityIntelDB(db_path) if db_path else None
    tool = BusinessIntelTool(db=db)

    result = asyncio.run(tool.search(query))
    leads = result.metadata.get("leads", [])

    typer.echo(f"Found {len(leads)} lead(s):")
    for idx, lead in enumerate(leads, 1):
        phone_str = f" | Phone: {lead.get('phone')}" if lead.get("phone") else ""
        typer.echo(f"  {idx}. {lead.get('name')} ({lead.get('category')}) - {lead.get('address')}{phone_str}")

    if output:
        with open(output, "w", encoding="utf-8") as fh:
            json.dump(result.metadata, fh, indent=2)
        typer.echo(f"Results saved to {output}")
