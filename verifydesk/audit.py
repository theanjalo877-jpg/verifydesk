"""Append-only, SHA-256 hash-chained audit log.

event_hash = SHA-256(prev_hash || canonical JSON of the event body)
The first event links to GENESIS (64 zeros). Changing, removing or reordering any
event breaks every hash after it, which ``verify_chain`` reports.
"""
from __future__ import annotations

import hashlib
import json

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from .db import audit_events, utcnow

GENESIS = "0" * 64


def canonical(body: dict) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_hash(prev_hash: str, body: dict) -> str:
    return hashlib.sha256((prev_hash + canonical(body)).encode("utf-8")).hexdigest()


def _body(seq, occurred_at, actor_id, actor_name, actor_role, action, entity_type, entity_ref, payload) -> dict:
    return {"seq": seq, "occurred_at": occurred_at, "actor_id": actor_id, "actor_name": actor_name,
            "actor_role": actor_role, "action": action, "entity_type": entity_type,
            "entity_ref": entity_ref, "payload": payload}


def append(conn: Connection, *, actor: dict | None, action: str, entity_type: str, entity_ref: str,
           payload: dict) -> dict:
    """Append one event inside the caller's write transaction (which holds the write lock)."""
    head = conn.execute(select(audit_events.c.seq, audit_events.c.event_hash)
                        .order_by(audit_events.c.seq.desc()).limit(1)).first()
    seq = (head.seq + 1) if head else 1
    prev_hash = head.event_hash if head else GENESIS
    occurred_at = utcnow().isoformat(timespec="microseconds")
    actor = actor or {"id": None, "name": "System", "role": "system"}
    body = _body(seq, occurred_at, actor["id"], actor["name"], actor["role"], action, entity_type,
                 entity_ref, payload)
    event_hash = compute_hash(prev_hash, body)
    conn.execute(audit_events.insert().values(
        seq=seq, occurred_at=occurred_at, actor_id=actor["id"], actor_name=actor["name"],
        actor_role=actor["role"], action=action, entity_type=entity_type, entity_ref=entity_ref,
        payload=canonical(payload), prev_hash=prev_hash, event_hash=event_hash))
    return {**body, "prev_hash": prev_hash, "event_hash": event_hash}


def row_to_event(row) -> dict:
    return {"seq": row.seq, "occurred_at": row.occurred_at, "actor_id": row.actor_id,
            "actor_name": row.actor_name, "actor_role": row.actor_role, "action": row.action,
            "entity_type": row.entity_type, "entity_ref": row.entity_ref,
            "payload": json.loads(row.payload), "prev_hash": row.prev_hash, "event_hash": row.event_hash}


def verify_chain(conn: Connection) -> dict:
    expected_prev, count = GENESIS, 0
    for row in conn.execute(select(audit_events).order_by(audit_events.c.seq)):
        count += 1
        body = _body(row.seq, row.occurred_at, row.actor_id, row.actor_name, row.actor_role, row.action,
                     row.entity_type, row.entity_ref, json.loads(row.payload))
        if row.seq != count:
            return {"valid": False, "events": count, "broken_at": row.seq, "reason": "Sequence gap or reorder."}
        if row.prev_hash != expected_prev:
            return {"valid": False, "events": count, "broken_at": row.seq, "reason": "prev_hash does not link to the previous event."}
        if compute_hash(row.prev_hash, body) != row.event_hash:
            return {"valid": False, "events": count, "broken_at": row.seq, "reason": "Event content does not match its hash."}
        expected_prev = row.event_hash
    return {"valid": True, "events": count, "head": expected_prev, "broken_at": None, "reason": None}


def event_count(conn: Connection) -> int:
    return conn.execute(select(func.count()).select_from(audit_events)).scalar_one()
