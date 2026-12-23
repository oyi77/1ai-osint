"""Entity resolution and recursive pivot task mapping (Sprint 2).

Signal weights:
- Email in profile: 0.95
- Image hash match: 0.90
- Password reuse breach: 0.85
- Name + bio semantic match: 0.70
- Exact handle match: 0.60
- Handle variant: 0.35

Thresholds: >=0.85 confirmed, >=0.65 probable, >=0.40 possible, else lead-only.
Scores 0.40–0.85 produce merge proposals (never silent merge).
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from src.case.schema import Case, Entity, EntityType, LinkCertainty
from src.case.vault import EvidenceVault


def score_match(signal_type: str) -> float:
    """Return signal confidence weight."""
    weights = {
        "email_in_profile": 0.95,
        "image_hash_match": 0.90,
        "password_reuse": 0.85,
        "name_bio_semantic": 0.70,
        "exact_handle": 0.60,
        "handle_variant": 0.35,
    }
    return weights.get(signal_type, 0.5)


def determine_certainty(score: float) -> LinkCertainty:
    """Map confidence score to link certainty."""
    if score >= 0.85:
        return LinkCertainty.CONFIRMED
    elif score >= 0.65:
        return LinkCertainty.PROBABLE
    elif score >= 0.40:
        return LinkCertainty.POSSIBLE
    return LinkCertainty.LEAD_ONLY


def discover_signals(case: Case, vault: EvidenceVault) -> List[Dict[str, Any]]:
    """Scan vault evidence items and extract entity signal dicts."""
    signals: List[Dict[str, Any]] = []
    for ev in vault.all_items():
        signals.append({
            "type": "exact_handle",
            "identifier": case.subject,
            "entity_type": EntityType.ACCOUNT.value,
            "evidence_uid": ev.uid,
        })
    return signals


def resolve_entities(case: Case, new_signals: List[Dict[str, Any]]) -> Tuple[List[Entity], List[Dict[str, Any]]]:
    """Process new signals against case entities, returning updated entities and merge proposals."""
    merge_proposals: List[Dict[str, Any]] = case.merge_proposals
    entities_map = {e.id: e for e in case.entities}

    for sig in new_signals:
        sig_type = sig.get("type", "exact_handle")
        identifier = sig.get("identifier", "").strip()
        e_type = EntityType(sig.get("entity_type", "account"))
        score = score_match(sig_type)
        certainty = determine_certainty(score)

        existing = None
        for e in entities_map.values():
            if e.identifier.lower() == identifier.lower() and e.type == e_type:
                existing = e
                break

        if existing:
            if sig.get("evidence_uid") and sig["evidence_uid"] not in existing.evidence_uids:
                existing.evidence_uids.append(sig["evidence_uid"])
            if certainty.value in ("confirmed", "probable") and existing.link_certainty != LinkCertainty.CONFIRMED:
                existing.link_certainty = certainty
        else:
            new_id = f"ENT-{len(entities_map) + 1:03d}"
            new_entity = Entity(
                id=new_id,
                type=e_type,
                identifier=identifier,
                link_certainty=certainty,
                evidence_uids=[sig.get("evidence_uid", "")] if sig.get("evidence_uid") else [],
            )
            entities_map[new_id] = new_entity

            if 0.40 <= score < 0.85:
                merge_proposals.append({
                    "proposal_id": f"PROP-{len(merge_proposals)+1:03d}",
                    "new_entity_id": new_id,
                    "identifier": identifier,
                    "score": score,
                    "reason": f"Signal '{sig_type}' score {score} falls in adjudication band.",
                })

    return list(entities_map.values()), merge_proposals


def generate_pivot_tasks(case: Case) -> List[Dict[str, Any]]:
    """Spawn recursive collection tasks for confirmed/probable entities."""
    tasks: List[Dict[str, Any]] = []
    for ent in case.entities:
        if ent.link_certainty in (LinkCertainty.CONFIRMED, LinkCertainty.PROBABLE):
            if ent.type == EntityType.EMAIL:
                tasks.append({"module": "data_leaks", "target": ent.identifier, "reason": "Confirmed email -> breach lookup"})
                tasks.append({"module": "people_finder", "target": ent.identifier, "reason": "Confirmed email -> people search"})
            elif ent.type == EntityType.ACCOUNT:
                tasks.append({"module": "people_finder", "target": ent.identifier, "reason": "Confirmed account -> cross-platform sweep"})
            elif ent.type == EntityType.PHONE:
                tasks.append({"module": "phone_intel", "target": ent.identifier, "reason": "Confirmed phone -> reverse lookup"})
            elif ent.type == EntityType.DOMAIN:
                tasks.append({"module": "domain_recon", "target": ent.identifier, "reason": "Confirmed domain -> whois/CT/Wayback"})
            elif ent.type == EntityType.WALLET:
                tasks.append({"module": "crypto", "target": ent.identifier, "reason": "Confirmed wallet -> chain analysis"})
    return tasks
