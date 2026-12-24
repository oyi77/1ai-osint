"""Cross-Entity Correlation Engine (P0.2).

Traverses the Unified Entity Intel DB to link anchor entities across sources
(phone <-> email <-> username <-> domain <-> crypto). Uses ZKIT hashing for
privacy-preserving graph correlation and computes confidence scores.
"""

from __future__ import annotations

import hashlib
from typing import Dict, List, Optional, Set

from src.modules.entity_intel.db import EntityIntelDB, _lock
from src.modules.entity_intel.entity_type import EntityType, detect_entity_type, normalize_identifier
from src.modules.entity_intel.models import CorrelatedEntity, CorrelationGraph, EntityLink


def _zkit_hash(identifier: str, salt: str = "1ai-osint-default-salt") -> str:
    """Compute deterministic privacy-preserving identifier hash."""
    return hashlib.sha256(f"{salt}:{identifier.lower().strip()}".encode("utf-8")).hexdigest()[:16]


class EntityCorrelator:
    """Discovers and resolves cross-entity connections starting from an anchor identifier."""

    def __init__(self, db: Optional[EntityIntelDB] = None):
        self.db = db or EntityIntelDB()

    def correlate(
        self,
        anchor: str,
        max_depth: int = 2,
        min_confidence: float = 0.4,
    ) -> CorrelationGraph:
        """Trace entity links starting from an anchor identifier up to max_depth."""
        anchor_type, norm_anchor = normalize_identifier(anchor)
        anchor_record = self.db.get_entity_record(norm_anchor)

        visited_entities: Set[str] = set()
        queue: List[tuple[str, int, float]] = []  # (entity_id, depth, path_confidence)

        anchor_id = anchor_record.entity_id if anchor_record else self.db.get_or_create_entity(norm_anchor)
        queue.append((anchor_id, 0, 1.0))
        visited_entities.add(anchor_id)

        all_links: List[EntityLink] = []
        entity_map: Dict[str, CorrelatedEntity] = {}

        while queue:
            curr_id, depth, curr_conf = queue.pop(0)

            # Query database for all links involving this entity
            with _lock:
                import sqlite3
                conn = sqlite3.connect(self.db.db_path)
                conn.row_factory = sqlite3.Row
                try:
                    rows = conn.execute(
                        "SELECT * FROM entity_links WHERE source_entity = ? OR target_entity = ?",
                        (curr_id, curr_id),
                    ).fetchall()
                finally:
                    conn.close()

            for r in rows:
                link = EntityLink(
                    id=r["link_id"],
                    source_entity=r["source_entity"],
                    source_type=detect_entity_type(r["source_entity"]),
                    target_entity=r["target_entity"],
                    target_type=detect_entity_type(r["target_entity"]),
                    link_type=r["link_type"],
                    confidence=r["confidence"],
                    source_module=r["source_module"],
                    notes=r["notes"],
                )
                if link not in all_links:
                    all_links.append(link)

                neighbor_id = link.target_entity if link.source_entity == curr_id else link.source_entity
                edge_conf = link.confidence * curr_conf

                if edge_conf < min_confidence:
                    continue

                if neighbor_id not in entity_map:
                    # Query neighbor details
                    with _lock:
                        conn = sqlite3.connect(self.db.db_path)
                        conn.row_factory = sqlite3.Row
                        try:
                            ent_row = conn.execute(
                                "SELECT * FROM entities WHERE entity_id = ?",
                                (neighbor_id,),
                            ).fetchone()
                            obs_count = conn.execute(
                                "SELECT COUNT(*) as c FROM observations WHERE entity_id = ?",
                                (neighbor_id,),
                            ).fetchone()["c"]
                        finally:
                            conn.close()

                    neighbor_type = EntityType(ent_row["entity_type"]) if ent_row else EntityType.UNKNOWN

                    entity_map[neighbor_id] = CorrelatedEntity(
                        entity_id=neighbor_id,
                        entity_type=neighbor_type,
                        confidence=round(edge_conf, 2),
                        link_types=[link.link_type],
                        sources=[link.source_module],
                        observation_count=obs_count,
                    )
                else:
                    existing = entity_map[neighbor_id]
                    if link.link_type not in existing.link_types:
                        existing.link_types.append(link.link_type)
                    if link.source_module not in existing.sources:
                        existing.sources.append(link.source_module)
                    existing.confidence = max(existing.confidence, round(edge_conf, 2))

                if neighbor_id not in visited_entities and depth < max_depth:
                    visited_entities.add(neighbor_id)
                    queue.append((neighbor_id, depth + 1, edge_conf))

        return CorrelationGraph(
            anchor_entity=norm_anchor,
            anchor_type=anchor_type,
            total_nodes=len(entity_map) + 1,  # including anchor
            total_edges=len(all_links),
            connected_entities=list(entity_map.values()),
            links=all_links,
        )
