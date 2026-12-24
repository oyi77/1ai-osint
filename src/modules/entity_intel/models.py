"""Pydantic data models for the Unified Entity Intel & Correlation platform."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.modules.entity_intel.entity_type import EntityType


class Observation(BaseModel):
    """An observation recorded about an entity by an OSINT source or module."""

    id: str = Field(default_factory=lambda: f"obs-{uuid.uuid4().hex[:12]}")
    entity_id: str
    entity_type: EntityType
    source: str
    data: Dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    status: str = Field(default="ok")
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None


class EntityLink(BaseModel):
    """A direct or inferred link between two entities."""

    id: str = Field(default_factory=lambda: f"lnk-{uuid.uuid4().hex[:12]}")
    source_entity: str
    source_type: EntityType
    target_entity: str
    target_type: EntityType
    link_type: str = Field(default="associated_with")  # e.g. "alias_of", "whois_owner", "carrier_holder"
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    source_module: str = Field(default="correlation")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    notes: Optional[str] = None


class EntityRecord(BaseModel):
    """An entity profile in the unified intelligence store."""

    entity_id: str
    entity_type: EntityType
    observations: List[Observation] = Field(default_factory=list)
    links: List[EntityLink] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CorrelatedEntity(BaseModel):
    """An entity discovered within an investigation graph."""

    entity_id: str
    entity_type: EntityType
    confidence: float
    link_types: List[str] = Field(default_factory=list)
    sources: List[str] = Field(default_factory=list)
    observation_count: int = 0


class CorrelationGraph(BaseModel):
    """Graph of all entities linked to the anchor target."""

    anchor_entity: str
    anchor_type: EntityType
    total_nodes: int
    total_edges: int
    connected_entities: List[CorrelatedEntity] = Field(default_factory=list)
    links: List[EntityLink] = Field(default_factory=list)


class DossierReport(BaseModel):
    """Comprehensive intelligence dossier across all sources and correlations."""

    dossier_id: str = Field(default_factory=lambda: f"DOS-{uuid.uuid4().hex[:8].upper()}")
    target: str
    target_type: EntityType
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: str
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    observations: List[Observation] = Field(default_factory=list)
    correlation_graph: Optional[CorrelationGraph] = None
    key_findings: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
