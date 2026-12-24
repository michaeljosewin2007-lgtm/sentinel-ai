"""Append-only audit trail for administrative and security-relevant actions.

Each entry carries a keyed hash over its content and the previous entry, so editing, removing or reordering entries
is detectable. The gateway's database role can insert and read, but not update or delete.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AuditEntry, now
from .safe import safe_json

_LOCK = 7305117
GENESIS = "0" * 64


def _digest(prev: str, created_at: str, actor: str, action: str, target: str, detail: dict[str, Any]) -> str:
    body = json.dumps([prev, created_at, actor, action, target, detail], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = get_settings().secret_key.get_secret_value().encode()
    return hmac.new(key, b"audit:" + body.encode(), hashlib.sha256).hexdigest()


def record(db: Session, actor: str, action: str, target: str = "", detail: dict[str, Any] | None = None) -> None:
    """Add an entry in the caller's transaction, so a change and its audit entry succeed or fail together."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK})
    prev = db.scalar(select(AuditEntry.entry_hash).order_by(AuditEntry.seq.desc()).limit(1)) or GENESIS
    created, clean = now(), safe_json(detail or {})
    db.add(
        AuditEntry(
            created_at=created,
            actor=actor[:80],
            action=action,
            target=target[:120],
            detail=clean,
            prev_hash=prev,
            entry_hash=_digest(prev, created.isoformat(), actor[:80], action, target[:120], clean),
        )
    )
    db.flush()


def verify(db: Session) -> dict[str, Any]:
    prev, count = GENESIS, 0
    for e in db.scalars(select(AuditEntry).order_by(AuditEntry.seq).execution_options(yield_per=500)):
        count += 1
        if e.prev_hash != prev or e.entry_hash != _digest(prev, e.created_at.isoformat(), e.actor, e.action, e.target, e.detail):
            return {"intact": False, "entries": count, "broken_at": e.seq}
        prev = e.entry_hash
    return {"intact": True, "entries": count, "broken_at": None}
