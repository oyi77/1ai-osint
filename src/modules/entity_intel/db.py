"""Unified Entity Intel Database (SQLite store).

Aggregates observations across all entity types (phone, email, username, domain, crypto)
and sources into one queryable database. Supports TTL cache invalidation and entity linking.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from src.modules.entity_intel.entity_type import EntityType, detect_entity_type, normalize_identifier
from src.modules.entity_intel.models import EntityLink, EntityRecord, Observation

_DEFAULT_DB = "state/entity_intel.db"
_lock = threading.Lock()
_default_path: str | None = None

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    entity_id   TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    normalized  TEXT NOT NULL UNIQUE,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_entities_normalized ON entities(normalized);

CREATE TABLE IF NOT EXISTS observations (
    obs_id      TEXT PRIMARY KEY,
    entity_id   TEXT NOT NULL,
    source      TEXT NOT NULL,
    data        TEXT NOT NULL,
    confidence  REAL NOT NULL DEFAULT 0.8,
    status      TEXT NOT NULL DEFAULT 'ok',
    fetched_at  TEXT NOT NULL,
    expires_at  TEXT,
    FOREIGN KEY(entity_id) REFERENCES entities(entity_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_obs_entity ON observations(entity_id);

CREATE TABLE IF NOT EXISTS entity_links (
    link_id        TEXT PRIMARY KEY,
    source_entity  TEXT NOT NULL,
    target_entity  TEXT NOT NULL,
    link_type      TEXT NOT NULL DEFAULT 'associated_with',
    confidence     REAL NOT NULL DEFAULT 0.7,
    source_module  TEXT NOT NULL DEFAULT 'correlation',
    created_at     TEXT NOT NULL,
    notes          TEXT
);
CREATE INDEX IF NOT EXISTS idx_links_src ON entity_links(source_entity);
CREATE INDEX IF NOT EXISTS idx_links_tgt ON entity_links(target_entity);

CREATE TABLE IF NOT EXISTS entity_snapshots (
    entity_id      TEXT PRIMARY KEY,
    snapshot_data  TEXT NOT NULL,
    snapshot_at    TEXT NOT NULL,
    version        INTEGER NOT NULL DEFAULT 1
);
"""


def default_db_path() -> str:
    """Return default entity intel DB path."""
    global _default_path
    if _default_path is None:
        _default_path = os.environ.get("ENTITY_INTEL_DB") or _DEFAULT_DB
    return _default_path


def set_default_db_path(path: str) -> None:
    """Override default DB path (used in testing)."""
    global _default_path
    _default_path = path


def _connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EntityIntelDB:
    """Manager for the unified entity intel SQLite database."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or default_db_path()

    def get_or_create_entity(self, identifier: str, etype: Optional[EntityType] = None) -> str:
        """Return canonical entity_id for an identifier, creating the record if needed."""
        norm_type, norm_id = normalize_identifier(identifier, etype)
        now = _now()

        with _lock:
            conn = _connect(self.db_path)
            try:
                row = conn.execute(
                    "SELECT entity_id FROM entities WHERE normalized = ?",
                    (norm_id,),
                ).fetchone()
                if row:
                    conn.execute(
                        "UPDATE entities SET last_seen = ? WHERE normalized = ?",
                        (now, norm_id),
                    )
                    conn.commit()
                    return row["entity_id"]

                entity_id = f"ent-{norm_type.value[:3]}-{abs(hash(norm_id)) % 100000000:08d}"
                conn.execute(
                    """
                    INSERT INTO entities (entity_id, entity_type, normalized, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(normalized) DO UPDATE SET last_seen = excluded.last_seen
                    """,
                    (entity_id, norm_type.value, norm_id, now, now),
                )
                conn.commit()
                return entity_id
            finally:
                conn.close()

    def add_observation(
        self,
        identifier: str,
        source: str,
        data: dict[str, Any],
        confidence: float = 0.8,
        status: str = "ok",
        ttl_seconds: Optional[int] = None,
        etype: Optional[EntityType] = None,
    ) -> Observation:
        """Add an observation for an entity."""
        entity_id = self.get_or_create_entity(identifier, etype)
        obs = Observation(
            entity_id=entity_id,
            entity_type=detect_entity_type(identifier),
            source=source,
            data=data,
            confidence=confidence,
            status=status,
            fetched_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds) if ttl_seconds else None,
        )

        with _lock:
            conn = _connect(self.db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO observations (obs_id, entity_id, source, data, confidence, status, fetched_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        obs.id,
                        obs.entity_id,
                        obs.source,
                        json.dumps(obs.data),
                        obs.confidence,
                        obs.status,
                        obs.fetched_at.isoformat(),
                        obs.expires_at.isoformat() if obs.expires_at else None,
                    ),
                )
                conn.commit()
                return obs
            finally:
                conn.close()

    def get_entity_record(self, identifier: str) -> Optional[EntityRecord]:
        """Fetch full entity record including observations and links."""
        norm_type, norm_id = normalize_identifier(identifier)
        with _lock:
            conn = _connect(self.db_path)
            try:
                row = conn.execute(
                    "SELECT * FROM entities WHERE normalized = ?",
                    (norm_id,),
                ).fetchone()
                if not row:
                    return None

                entity_id = row["entity_id"]
                etype = EntityType(row["entity_type"])

                obs_rows = conn.execute(
                    "SELECT * FROM observations WHERE entity_id = ? ORDER BY fetched_at DESC",
                    (entity_id,),
                ).fetchall()

                observations = [
                    Observation(
                        id=o["obs_id"],
                        entity_id=o["entity_id"],
                        entity_type=etype,
                        source=o["source"],
                        data=json.loads(o["data"]),
                        confidence=o["confidence"],
                        status=o["status"],
                        fetched_at=datetime.fromisoformat(o["fetched_at"]),
                        expires_at=datetime.fromisoformat(o["expires_at"]) if o["expires_at"] else None,
                    )
                    for o in obs_rows
                ]

                link_rows = conn.execute(
                    "SELECT * FROM entity_links WHERE source_entity = ? OR target_entity = ?",
                    (entity_id, entity_id),
                ).fetchall()

                links = [
                    EntityLink(
                        id=row["link_id"],
                        source_entity=row["source_entity"],
                        source_type=etype,
                        target_entity=row["target_entity"],
                        target_type=etype,
                        link_type=row["link_type"],
                        confidence=row["confidence"],
                        source_module=row["source_module"],
                        created_at=datetime.fromisoformat(row["created_at"]),
                        notes=row["notes"],
                    )
                    for row in link_rows
                ]

                return EntityRecord(
                    entity_id=entity_id,
                    entity_type=etype,
                    observations=observations,
                    links=links,
                    first_seen=datetime.fromisoformat(row["first_seen"]),
                    last_seen=datetime.fromisoformat(row["last_seen"]),
                )
            finally:
                conn.close()

    def link_entities(
        self,
        source_identifier: str,
        target_identifier: str,
        link_type: str = "associated_with",
        confidence: float = 0.7,
        source_module: str = "correlation",
        notes: Optional[str] = None,
    ) -> EntityLink:
        """Create a link between two entities."""
        src_id = self.get_or_create_entity(source_identifier)
        tgt_id = self.get_or_create_entity(target_identifier)

        link = EntityLink(
            source_entity=src_id,
            source_type=detect_entity_type(source_identifier),
            target_entity=tgt_id,
            target_type=detect_entity_type(target_identifier),
            link_type=link_type,
            confidence=confidence,
            source_module=source_module,
            notes=notes,
        )

        with _lock:
            conn = _connect(self.db_path)
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO entity_links (link_id, source_entity, target_entity, link_type, confidence, source_module, created_at, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        link.id,
                        link.source_entity,
                        link.target_entity,
                        link.link_type,
                        link.confidence,
                        link.source_module,
                        link.created_at.isoformat(),
                        link.notes,
                    ),
                )
                conn.commit()
                return link
            finally:
                conn.close()

    def save_snapshot(self, identifier: str, snapshot_data: dict[str, Any]) -> None:
        """Save a snapshot of entity intelligence data."""
        entity_id = self.get_or_create_entity(identifier)
        now = _now()
        with _lock:
            conn = _connect(self.db_path)
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO entity_snapshots (entity_id, snapshot_data, snapshot_at, version)
                    VALUES (?, ?, ?, ?)
                    """,
                    (entity_id, json.dumps(snapshot_data), now, 1),
                )
                conn.commit()
            finally:
                conn.close()

    def get_snapshot(self, identifier: str) -> Optional[dict[str, Any]]:
        """Retrieve the latest snapshot for an entity."""
        norm_type, norm_id = normalize_identifier(identifier)
        with _lock:
            conn = _connect(self.db_path)
            try:
                row = conn.execute(
                    "SELECT snapshot_data FROM entity_snapshots WHERE entity_id = (SELECT entity_id FROM entities WHERE normalized = ?)",
                    (norm_id,),
                ).fetchone()
                if not row:
                    return None
                return json.loads(row["snapshot_data"])
            finally:
                conn.close()
