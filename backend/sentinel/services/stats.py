"""Numbers for the dashboard and reports. Everything is computed from recorded events, nothing is estimated or filled in."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, and_, case, func, select, text
from sqlalchemy.orm import Session

from ..models import Approval, Document, SecurityEvent, now

E = SecurityEvent
WINDOWS = {
    "1h": (timedelta(hours=1), "2 minutes"),
    "24h": (timedelta(hours=24), "1 hour"),
    "7d": (timedelta(days=7), "6 hours"),
    "30d": (timedelta(days=30), "1 day"),
}
_DECISIONS = ("ALLOW", "ALLOW_WITH_WARNING", "REQUIRE_REVIEW", "BLOCK")


def _where(start: datetime, end: datetime, source: str, application_id: str | None) -> Any:
    parts = [E.created_at >= start, E.created_at < end]
    if source != "ALL":
        parts.append(E.source == source)
    if application_id:
        parts.append(E.application_id == application_id)
    return and_(*parts)


def _counts(db: Session, stmt: Select[Any]) -> dict[str, int]:
    return {str(k): n for k, n in db.execute(stmt).all()}


def summary(
    db: Session, start: datetime, end: datetime, bucket: str, source: str = "LIVE", application_id: str | None = None
) -> dict[str, Any]:
    where = _where(start, end, source, application_id)
    decisions = _counts(db, select(E.decision, func.count()).where(where).group_by(E.decision))
    total = sum(decisions.values())
    category = func.jsonb_array_elements_text(E.categories).label("category")
    categories = select(category).where(where, E.categories != text("'[]'::jsonb")).subquery()
    label = func.jsonb_array_elements_text(E.source_labels).label("label")
    labels = select(label, E.decision).where(where).subquery()
    slot = func.date_bin(text(f"interval '{bucket}'"), E.created_at, text("timestamptz '2000-01-01 00:00:00+00'")).label("slot")
    series = db.execute(
        select(slot, *[func.sum(case((E.decision == d, 1), else_=0)).label(d) for d in _DECISIONS])
        .where(where)
        .group_by(slot)
        .order_by(slot)
    ).all()
    policy = func.jsonb_array_elements(E.policies).label("p")
    policies = select(policy).where(where, E.policies != text("'[]'::jsonb")).subquery()
    p_id, p_name = policies.c.p.op("->>")("id"), policies.c.p.op("->>")("name")
    latency = db.execute(
        select(func.percentile_cont(0.5).within_group(E.latency_ms), func.percentile_cont(0.95).within_group(E.latency_ms)).where(where)
    ).one()
    return {
        "start": start,
        "end": end,
        "source": source,
        "bucket": bucket,
        "total": total,
        "decisions": {d: decisions.get(d, 0) for d in _DECISIONS},
        "risk_levels": _counts(db, select(E.risk_level, func.count()).where(where).group_by(E.risk_level)),
        "kinds": _counts(db, select(E.kind, func.count()).where(where).group_by(E.kind)),
        "categories": _counts(
            db, select(categories.c.category, func.count()).group_by(categories.c.category).order_by(func.count().desc())
        ),
        "labels": [
            {"label": a, "decision": d, "count": n}
            for a, d, n in db.execute(select(labels.c.label, labels.c.decision, func.count()).group_by(labels.c.label, labels.c.decision))
        ],
        "policies": [
            {"id": i, "name": n, "count": c}
            for i, n, c in db.execute(select(p_id, func.max(p_name), func.count()).group_by(p_id).order_by(func.count().desc()).limit(10))
        ],
        "tools": [
            {"tool": t, "decision": d, "count": n}
            for t, d, n in db.execute(
                select(E.tool_name, E.decision, func.count()).where(where, E.kind == "TOOL").group_by(E.tool_name, E.decision)
            )
        ],
        "applications": _counts(
            db, select(E.application_name, func.count()).where(where).group_by(E.application_name).order_by(func.count().desc()).limit(20)
        ),
        "reviews": _counts(db, select(E.review_status, func.count()).where(where, E.review_status != "NONE").group_by(E.review_status)),
        "series": [{"time": row.slot, **{d: int(getattr(row, d) or 0) for d in _DECISIONS}} for row in series],
        "latency_ms": {"p50": latency[0], "p95": latency[1]},
    }


def overview(db: Session, window: str, source: str) -> dict[str, Any]:
    span, bucket = WINDOWS[window]
    end = now()
    result = summary(db, end - span, end, bucket, source)
    prior = _where(end - 2 * span, end - span, source, None)
    result["previous_total"] = db.scalar(select(func.count()).select_from(E).where(prior))
    result["pending_approvals"] = db.scalar(
        select(func.count()).select_from(Approval).where(Approval.status == "PENDING", Approval.expires_at > end)
    )
    result["quarantined_documents"] = db.scalar(
        select(func.count()).select_from(Document).where(Document.status.in_(("QUARANTINED", "BLOCKED")))
    )
    return result


def _cell(value: Any) -> str:
    """Spreadsheets run cells that start with these characters as formulas."""
    body = "" if value is None else str(value)
    return "'" + body if body[:1] in ("=", "+", "-", "@", "\t", "\r") else body


def events_csv(db: Session, start: datetime, end: datetime, source: str, limit: int = 50_000) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        [
            "time",
            "request_id",
            "kind",
            "application",
            "agent",
            "tool",
            "decision",
            "risk_score",
            "risk_level",
            "categories",
            "policies",
            "review_status",
        ]
    )
    for e in db.scalars(select(E).where(_where(start, end, source, None)).order_by(E.seq.desc()).limit(limit)):
        writer.writerow(
            [
                _cell(v)
                for v in (
                    e.created_at.isoformat(),
                    e.request_id,
                    e.kind,
                    e.application_name,
                    e.agent_name,
                    e.tool_name,
                    e.decision,
                    e.risk_score,
                    e.risk_level,
                    " ".join(e.categories),
                    " ".join(p["id"] for p in e.policies),
                    e.review_status,
                )
            ]
        )
    return out.getvalue()


def markdown(data: dict[str, Any]) -> str:
    def table(title: str, rows: list[tuple[str, Any]]) -> str:
        clean = [(str(k).replace("|", "\\|"), v) for k, v in rows]
        return (
            f"\n## {title}\n\n| Item | Count |\n|---|---:|\n" + "".join(f"| {k} | {v} |\n" for k, v in clean)
            if clean
            else f"\n## {title}\n\nNo events.\n"
        )

    return (
        f"# Sentinel AI security report\n\nPeriod: {data['start']:%Y-%m-%d %H:%M} to {data['end']:%Y-%m-%d %H:%M} UTC  \nEvents: {data['total']} ({data['source'].lower()})\n"
        + table("Decisions", list(data["decisions"].items()))
        + table("Risk levels", list(data["risk_levels"].items()))
        + table("Detection categories", list(data["categories"].items()))
        + table("Policies applied", [(f"{p['id']} {p['name']}", p["count"]) for p in data["policies"]])
        + table("Applications", list(data["applications"].items()))
        + table("Reviews", list(data["reviews"].items()))
        + "\nCounts cover what the gateway saw and recognised. Attacks it did not detect are not in this report.\n"
    )
