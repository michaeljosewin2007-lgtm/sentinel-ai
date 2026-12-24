"""Routes for signed-in people. API keys are not accepted anywhere in this module."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import schemas
from ..config import get_settings
from ..core.policy import FIELDS, OPS, Kind, Policy, PolicyError, Scope, validate_policy
from ..core.sensitive import PII_KINDS, protect
from ..core.tools import CODE_EXECUTION
from ..core.trust import PROFILES, TrustLabel
from ..core.types import CATEGORY_TEXT, DETECTOR_VERSION, Decision, RequestContext, RiskLevel
from ..errors import ApiError
from ..lab import runner
from ..models import (
    Agent,
    ApiKey,
    Application,
    Approval,
    AuditEntry,
    Document,
    DocumentChunk,
    LabRun,
    PolicyRow,
    PolicyVersion,
    ProtectedItemRow,
    SecurityEvent,
    SettingRow,
    Tool,
    ToolGrant,
    User,
    UserSession,
    new_id,
    now,
)
from ..security import (
    COOKIE,
    SCOPES,
    Admin,
    Analyst,
    AppCaller,
    CurrentPerson,
    Db,
    ElevatedAdmin,
    check_password_rules,
    create_api_key,
    csrf_token,
    current_person,
    enforce_limit,
    hash_password,
    limiter,
    start_session,
    verify_password,
)
from ..services import documents, gateway, stats
from ..services.audit import record
from ..services.audit import verify as verify_audit
from ..services.runtime import RuntimeSettings, active_classifier, protection_key, runtime, snapshot
from . import views
from .gateway import read_upload

router = APIRouter(tags=["dashboard"])
signed_in = [Depends(current_person)]
CONSOLE_APP = "Sentinel console"


def _get(db: Session, model: Any, key: str, name: str) -> Any:
    row = db.get(model, key)
    if row is None:
        raise ApiError(404, "not_found", f"{name} not found")
    return row


def _commit(db: Session, conflict: str) -> None:
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise ApiError(409, "conflict", conflict) from e


# --- Session ------------------------------------------------------------------------------------------------


def _me(user: User, token_hash: str, elevated: bool) -> dict[str, Any]:
    return {"username": user.username, "role": user.role, "csrf_token": csrf_token(token_hash), "elevated": elevated}


@router.post("/auth/login")
def login(body: schemas.LoginIn, request: Request, response: Response, db: Db) -> dict[str, Any]:
    client = request.client.host if request.client else "unknown"
    name = body.username.strip().lower()
    attempts = get_settings().login_attempts
    enforce_limit(f"login-ip:{client}", attempts * 4, 900)
    enforce_limit(f"login:{client}:{name}", attempts, 900)
    user = db.scalar(select(User).where(User.username == name))
    if not verify_password(user.password_hash if user else None, body.password) or user is None or user.disabled:
        record(db, name or "unknown", "auth.login_failed", "", {"from": client})
        db.commit()
        raise ApiError(401, "invalid_login", "The user name or password is wrong")
    limiter.reset(f"login:{client}:{name}")
    user.last_login_at = now()
    digest = start_session(db, user, response)
    record(db, user.username, "auth.login", "", {"from": client})
    db.commit()
    return _me(user, digest, True)


@router.post("/auth/logout", status_code=204)
def logout(person: CurrentPerson, response: Response, db: Db) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == person.token_hash))
    db.commit()
    response.delete_cookie(COOKIE, path="/")


@router.get("/auth/me")
def me(person: CurrentPerson, db: Db) -> dict[str, Any]:
    return _me(db.get(User, person.id), person.token_hash, person.elevated)  # type: ignore[arg-type]


@router.post("/auth/elevate")
def elevate(body: schemas.PasswordIn, person: CurrentPerson, db: Db) -> dict[str, Any]:
    """Confirm the password again before sensitive changes."""
    enforce_limit(f"elevate:{person.id}", get_settings().login_attempts, 900)
    user = db.get(User, person.id)
    if user is None or not verify_password(user.password_hash, body.password):
        record(db, person.username, "auth.elevation_failed")
        db.commit()
        raise ApiError(403, "wrong_password", "The password is wrong")
    limiter.reset(f"elevate:{person.id}")
    db.execute(
        update(UserSession)
        .where(UserSession.token_hash == person.token_hash)
        .values(elevated_until=now() + timedelta(minutes=get_settings().elevation_minutes))
    )
    db.commit()
    return _me(user, person.token_hash, True)


@router.post("/auth/password", status_code=204)
def change_password(body: schemas.PasswordChangeIn, person: CurrentPerson, db: Db) -> None:
    enforce_limit(f"elevate:{person.id}", get_settings().login_attempts, 900)
    user = db.get(User, person.id)
    if user is None or not verify_password(user.password_hash, body.current_password):
        raise ApiError(403, "wrong_password", "The current password is wrong")
    check_password_rules(body.new_password, user.username)
    user.password_hash = hash_password(body.new_password)
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.token_hash != person.token_hash))
    record(db, user.username, "auth.password_changed", user.username)
    db.commit()


# --- Overview, events, reports ----------------------------------------------------------------------------------

Source = Literal["LIVE", "CONSOLE", "ALL"]


@router.get("/stats", dependencies=signed_in)
def overview(db: Db, window: Literal["1h", "24h", "7d", "30d"] = "24h", source: Source = "LIVE") -> dict[str, Any]:
    return stats.overview(db, window, source)


@router.post("/events/{request_id}/review")
def review_event(request_id: str, body: schemas.ReviewIn, person: Analyst, db: Db) -> dict[str, Any]:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.request_id == request_id))
    if event is None:
        raise ApiError(404, "not_found", "Event not found")
    event.review_status, event.review_note, event.reviewed_by, event.reviewed_at = body.verdict, body.note, person.username, now()
    record(db, person.username, "event.reviewed", request_id, {"verdict": body.verdict})
    db.commit()
    return views.event_view(event)


def _period(start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    last = end or now()
    first = start or last - timedelta(days=7)
    first, last = (d if d.tzinfo else d.replace(tzinfo=UTC) for d in (first, last))
    if not first < last or last - first > timedelta(days=400):
        raise ApiError(422, "invalid_period", "Choose a period of at most 400 days")
    return first, last


@router.get("/reports/{fmt}", dependencies=signed_in)
def report(
    fmt: Literal["json", "csv", "markdown"], db: Db, start: datetime | None = None, end: datetime | None = None, source: Source = "LIVE"
) -> Any:
    first, last = _period(start, end)
    name = f"sentinel-report-{first:%Y%m%d}-{last:%Y%m%d}"
    if fmt == "csv":
        return Response(
            stats.events_csv(db, first, last, source),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{name}.csv"'},
        )
    span = last - first
    data = stats.summary(db, first, last, "1 hour" if span <= timedelta(days=2) else "1 day", source)
    if fmt == "markdown":
        return Response(
            stats.markdown(data), media_type="text/markdown", headers={"Content-Disposition": f'attachment; filename="{name}.md"'}
        )
    return data


# --- Console: try the engines by hand ---------------------------------------------------------------------------------


def console_caller(db: Session, person: Any) -> AppCaller:
    row = db.scalar(select(Application).where(Application.name == CONSOLE_APP))
    if row is None:
        row = Application(name=CONSOLE_APP, description="Used by people who test content in the dashboard", environment="development")
        db.add(row)
        _commit(db, "Try again")
    enforce_limit(f"console:{person.id}", 120)
    return AppCaller(row.id, row.name, row.environment, frozenset({*SCOPES}), "CONSOLE")


@router.post("/console/inspect", response_model=schemas.InspectOut)
def console_inspect(body: schemas.InspectIn, person: Analyst, db: Db) -> Any:
    return gateway.inspect(db, console_caller(db, person), body)


@router.post("/console/output", response_model=schemas.OutputOut)
def console_output(body: schemas.OutputIn, person: Analyst, db: Db) -> Any:
    return gateway.check_output(db, console_caller(db, person), body)


# --- Trust boundaries -----------------------------------------------------------------------------------------------


@router.get("/trust/labels", dependencies=signed_in)
def trust_labels() -> list[dict[str, Any]]:
    return [
        {"label": p.label, "rank": p.rank, "authority": p.authority.name, "tier": p.tier, "summary": p.summary} for p in PROFILES.values()
    ]


@router.get("/trust/segments/{segment_id}", dependencies=signed_in)
def lineage(segment_id: str, db: Db) -> dict[str, Any]:
    """Where a segment came from, up to 60 ancestors."""
    from ..models import SegmentRow

    nodes: dict[str, Any] = {}
    queue = [segment_id]
    app_id = None
    while queue and len(nodes) < 60:
        row = db.get(SegmentRow, queue.pop(0))
        if row is None or row.id in nodes or (app_id and row.application_id != app_id):
            continue
        app_id = row.application_id
        nodes[row.id] = views.pick(
            row,
            "id",
            "declared_label",
            "effective_label",
            "taint",
            "operation",
            "parent_ids",
            "origin",
            "decision",
            "created_at",
            "request_id",
            "document_id",
        )
        queue += row.parent_ids
    if not nodes:
        raise ApiError(404, "not_found", "Segment not found")
    return {"root": segment_id, "nodes": list(nodes.values())}


@router.get("/trust/recent", dependencies=signed_in)
def recent_segments(db: Db, limit: Annotated[int, Query(ge=1, le=100)] = 40, only_adjusted: bool = False) -> list[dict[str, Any]]:
    from ..models import SegmentRow

    stmt = select(SegmentRow, Application.name).join(Application, Application.id == SegmentRow.application_id)
    if only_adjusted:
        stmt = stmt.where(SegmentRow.declared_label != SegmentRow.effective_label)
    rows = db.execute(stmt.order_by(SegmentRow.created_at.desc()).limit(limit))
    return [
        {
            **views.pick(
                s, "id", "declared_label", "effective_label", "taint", "operation", "parent_ids", "origin", "decision", "created_at"
            ),
            "application": name,
        }
        for s, name in rows
    ]


# --- Applications, keys, agents, tools, grants ------------------------------------------------------------------------------


@router.get("/registry", dependencies=signed_in)
def registry(db: Db) -> dict[str, Any]:
    """The application behind the dashboard's own tests is left out: nobody connects to it, so it needs no keys or agents."""
    applications = db.scalars(select(Application).where(Application.name != CONSOLE_APP).order_by(Application.name))
    return {
        "applications": [views.application_view(a) for a in applications],
        "agents": [views.agent_view(a) for a in db.scalars(select(Agent).order_by(Agent.name))],
        "tools": [views.tool_view(t) for t in db.scalars(select(Tool).order_by(Tool.name))],
        "grants": [views.grant_view(g) for g in db.scalars(select(ToolGrant))],
        "scopes": SCOPES,
    }


@router.post("/applications", status_code=201)
def add_application(body: schemas.ApplicationIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = Application(**body.model_dump())
    db.add(row)
    record(db, person.username, "application.created", body.name)
    _commit(db, "An application with this name exists")
    return views.application_view(row)


@router.patch("/applications/{app_id}")
def change_application(app_id: str, body: schemas.ApplicationPatch, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _get(db, Application, app_id, "Application")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(row, k, v)
    record(db, person.username, "application.updated", row.name, changes)
    db.commit()
    return views.application_view(row)


@router.get("/keys")
def keys(_: Admin, db: Db) -> list[dict[str, Any]]:
    return [views.key_view(k) for k in db.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))]


@router.post("/applications/{app_id}/keys", status_code=201)
def add_key(app_id: str, body: schemas.ApiKeyIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    app = _get(db, Application, app_id, "Application")
    key, prefix, digest = create_api_key()
    row = ApiKey(
        application_id=app.id,
        name=body.name,
        prefix=prefix,
        key_hash=digest,
        scopes=sorted(set(body.scopes)),
        created_by=person.username,
        expires_at=now() + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
    )
    db.add(row)
    record(db, person.username, "key.created", f"{app.name}/{body.name}", {"prefix": prefix, "scopes": row.scopes})
    db.commit()
    return {**views.key_view(row), "key": key}


@router.delete("/keys/{key_id}", status_code=204)
def revoke_key(key_id: str, person: Admin, db: Db) -> None:
    """Revoking only removes access, so it works without confirming the password again."""
    row = _get(db, ApiKey, key_id, "API key")
    row.revoked_at = row.revoked_at or now()
    record(db, person.username, "key.revoked", row.name, {"prefix": row.prefix})
    db.commit()


@router.post("/agents", status_code=201)
def add_agent(body: schemas.AgentIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    app = _get(db, Application, body.application_id, "Application")
    row = Agent(**body.model_dump())
    db.add(row)
    record(db, person.username, "agent.created", f"{app.name}/{body.name}")
    _commit(db, "This application already has an agent with this name")
    return views.agent_view(row)


@router.patch("/agents/{agent_id}")
def change_agent(agent_id: str, body: schemas.AgentPatch, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _get(db, Agent, agent_id, "Agent")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(row, k, v)
    record(db, person.username, "agent.updated", row.name, changes)
    db.commit()
    return views.agent_view(row)


def _tool_values(body: schemas.ToolIn) -> dict[str, Any]:
    values = body.model_dump(mode="json")
    if CODE_EXECUTION.search(body.name):
        values |= {"sensitivity": "CRITICAL", "requires_approval": True, "side_effects": True}
    return values


@router.post("/tools", status_code=201)
def add_tool(body: schemas.ToolIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = Tool(**_tool_values(body))
    db.add(row)
    record(db, person.username, "tool.created", body.name, {"sensitivity": row.sensitivity, "side_effects": row.side_effects})
    _commit(db, "A tool with this name exists")
    return views.tool_view(row)


@router.put("/tools/{tool_id}")
def change_tool(tool_id: str, body: schemas.ToolIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _get(db, Tool, tool_id, "Tool")
    before = {k: getattr(row, k) for k in ("name", "sensitivity", "side_effects", "requires_approval", "enabled")}
    for k, v in _tool_values(body).items():
        setattr(row, k, v)
    record(db, person.username, "tool.updated", row.name, {"before": before, "after": {k: getattr(row, k) for k in before}})
    _commit(db, "A tool with this name exists")
    return views.tool_view(row)


@router.post("/grants", status_code=201)
def add_grant(body: schemas.GrantIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    agent, tool = _get(db, Agent, body.agent_id, "Agent"), _get(db, Tool, body.tool_id, "Tool")
    row = ToolGrant(agent_id=agent.id, tool_id=tool.id, limits=body.limits.model_dump(exclude_defaults=True), created_by=person.username)
    db.add(row)
    record(db, person.username, "grant.created", f"{agent.name} -> {tool.name}", row.limits)
    _commit(db, "This agent already has this tool")
    return views.grant_view(row)


@router.delete("/grants/{grant_id}", status_code=204)
def remove_grant(grant_id: str, person: Admin, db: Db) -> None:
    row = _get(db, ToolGrant, grant_id, "Grant")
    agent, tool = db.get(Agent, row.agent_id), db.get(Tool, row.tool_id)
    db.delete(row)
    record(db, person.username, "grant.removed", f"{agent.name if agent else '?'} -> {tool.name if tool else '?'}")
    db.commit()


# --- Approvals ------------------------------------------------------------------------------------------------------------


@router.get("/approvals", dependencies=signed_in)
def approvals(db: Db, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[dict[str, Any]]:
    current = now()
    rows = db.scalars(select(Approval).order_by((Approval.status == "PENDING").desc(), Approval.requested_at.desc()).limit(limit))
    return [{**views.approval_view(a), "expired": a.expires_at <= current and a.status in ("PENDING", "APPROVED")} for a in rows]


@router.post("/approvals/{approval_id}")
def decide_approval(approval_id: str, body: schemas.ApprovalIn, person: Analyst, db: Db) -> dict[str, Any]:
    row = _get(db, Approval, approval_id, "Approval")
    status = "APPROVED" if body.approve else "REJECTED"
    changed = db.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == "PENDING", Approval.expires_at > now())
        .values(status=status, decided_by=person.username, decided_at=now(), note=body.note)
    )
    if changed.rowcount != 1:
        raise ApiError(409, "already_decided", "This request was already decided or has expired")
    record(db, person.username, f"approval.{status.lower()}", row.id, {"agent": row.agent_name, "tool": row.tool_name})
    db.commit()
    db.refresh(row)
    return views.approval_view(row)


# --- Documents ----------------------------------------------------------------------------------------------------------------


@router.get("/documents", dependencies=signed_in)
def list_documents(db: Db, limit: Annotated[int, Query(ge=1, le=200)] = 100) -> list[dict[str, Any]]:
    rows = db.execute(
        select(Document, Application.name)
        .join(Application, Application.id == Document.application_id)
        .order_by(Document.created_at.desc())
        .limit(limit)
    )
    return [{**views.document_view(d), "application": name} for d, name in rows]


@router.get("/documents/{doc_id}", dependencies=signed_in)
def get_document(doc_id: str, db: Db) -> dict[str, Any]:
    doc = _get(db, Document, doc_id, "Document")
    chunks = db.scalars(
        select(DocumentChunk)
        .where(DocumentChunk.document_id == doc_id)
        .order_by(DocumentChunk.flagged.desc(), DocumentChunk.ordinal)
        .limit(200)
    )
    return {**views.document_view(doc), "passages": [views.chunk_view(c) for c in chunks]}


@router.post("/console/documents", status_code=201)
def console_upload(
    person: Analyst,
    db: Db,
    file: Annotated[UploadFile, File()],
    application_id: Annotated[str, Form()] = "",
    source_uri: Annotated[str, Form(max_length=1000)] = "",
    trust_label: Annotated[TrustLabel, Form()] = TrustLabel.UNTRUSTED_DOCUMENT,
) -> dict[str, Any]:
    caller = console_caller(db, person)
    if trust_label not in (TrustLabel.UNTRUSTED_DOCUMENT, TrustLabel.UNTRUSTED_WEB_CONTENT, TrustLabel.TRUSTED_INTERNAL_DATA):
        raise ApiError(422, "invalid_label", "Documents are data. They cannot be labelled as instructions")
    if application_id:
        app = _get(db, Application, application_id, "Application")
        caller = AppCaller(app.id, app.name, app.environment, caller.scopes, "CONSOLE")
    name = file.filename or "document"
    doc, created = documents.ingest(
        db, caller, data=read_upload(file), filename=name, title=name, source_uri=source_uri, label=trust_label, added_by=person.username
    )
    record(db, person.username, "document.added", doc.id, {"title": doc.title, "status": doc.status})
    db.commit()
    return {**views.document_view(doc), "created": created}


@router.post("/documents/{doc_id}/review")
def review_document(doc_id: str, body: schemas.DocumentReviewIn, person: Analyst, db: Db) -> dict[str, Any]:
    """Releasing makes the clean passages retrievable. Flagged passages stay withheld."""
    doc = _get(db, Document, doc_id, "Document")
    doc.status = "RELEASED" if body.release else "BLOCKED"
    doc.reviewed_by, doc.reviewed_at, doc.review_note = person.username, now(), body.note
    record(db, person.username, "document.released" if body.release else "document.blocked", doc.id, {"title": doc.title})
    db.commit()
    return views.document_view(doc)


@router.delete("/documents/{doc_id}", status_code=204)
def delete_document(doc_id: str, person: Admin, db: Db) -> None:
    doc = _get(db, Document, doc_id, "Document")
    record(db, person.username, "document.deleted", doc.id, {"title": doc.title})
    db.execute(delete(Document).where(Document.id == doc_id))
    db.commit()


# --- Policies --------------------------------------------------------------------------------------------------------------------


def _checked_policy(id_: str, body: schemas.PolicyIn, version: int = 1) -> Policy:
    policy = Policy(
        id_,
        body.name,
        tuple(Scope(s) for s in body.scopes),
        Decision(body.effect),
        body.conditions,
        body.description,
        body.recommended_action,
        Kind(body.kind),
        body.enabled,
        version=version,
    )
    try:
        validate_policy(policy)
    except PolicyError as e:
        raise ApiError(422, "invalid_policy", str(e)) from e
    return policy


def _add_version(db: Session, row: PolicyRow, change: str, note: str, who: str) -> None:
    db.flush()
    db.add(PolicyVersion(policy_id=row.id, version=row.version, change=change, note=note, snapshot=snapshot(row), changed_by=who))


@router.get("/policies", dependencies=signed_in)
def list_policies(db: Db) -> list[dict[str, Any]]:
    return [views.policy_view(p) for p in db.scalars(select(PolicyRow).where(PolicyRow.deleted.is_(False)).order_by(PolicyRow.id))]


@router.get("/policies/schema", dependencies=signed_in)
def policy_schema() -> dict[str, Any]:
    return {
        "fields": {
            k: {"type": f.type, "scopes": f.scopes, "summary": f.summary, "values": f.values, "operators": OPS[f.type]}
            for k, f in FIELDS.items()
        },
        "effects": [d for d in Decision if d is not Decision.ALLOW],
        "categories": CATEGORY_TEXT,
    }


@router.get("/policies/{policy_id}/versions", dependencies=signed_in)
def policy_versions(policy_id: str, db: Db) -> list[dict[str, Any]]:
    rows = db.scalars(select(PolicyVersion).where(PolicyVersion.policy_id == policy_id).order_by(PolicyVersion.version.desc()))
    return [views.pick(v, "version", "change", "note", "snapshot", "changed_by", "changed_at") for v in rows]


@router.post("/policies", status_code=201)
def create_policy(body: schemas.PolicyIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    policy = _checked_policy(new_id("pol")[:16], body)
    row = PolicyRow(id=policy.id, **body.model_dump(), locked=False, builtin=False, version=1, updated_by=person.username)
    db.add(row)
    _add_version(db, row, "CREATED", "", person.username)
    record(db, person.username, "policy.created", row.id, {"name": row.name, "effect": row.effect})
    db.commit()
    runtime.clear()
    return views.policy_view(row)


def _editable(db: Session, policy_id: str) -> PolicyRow:
    row = db.get(PolicyRow, policy_id, with_for_update=True)
    if row is None or row.deleted:
        raise ApiError(404, "not_found", "Policy not found")
    if row.locked:
        raise ApiError(403, "policy_locked", "This guardrail is part of the product and cannot be changed")
    return row


def _apply(db: Session, row: PolicyRow, values: dict[str, Any], change: str, note: str, who: str) -> None:
    before = snapshot(row)
    for k, v in values.items():
        setattr(row, k, v)
    row.version += 1
    row.updated_by, row.updated_at = who, now()
    _add_version(db, row, change, note, who)
    changed = sorted(k for k, v in snapshot(row).items() if before[k] != v)
    record(db, who, f"policy.{change.lower()}", row.id, {"name": row.name, "version": row.version, "changed": changed, "note": note})
    db.commit()
    runtime.clear()


@router.put("/policies/{policy_id}")
def update_policy(policy_id: str, body: schemas.PolicyUpdate, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _editable(db, policy_id)
    if row.version != body.expected_version:
        raise ApiError(409, "version_conflict", f"This policy is now at version {row.version}. Reload it and apply your change again")
    values = body.model_dump(exclude={"expected_version", "note"})
    _checked_policy(policy_id, schemas.PolicyIn(**values))
    _apply(db, row, values, "UPDATED", body.note, person.username)
    return views.policy_view(row)


@router.post("/policies/{policy_id}/restore")
def restore_policy(policy_id: str, body: schemas.RestoreIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _editable(db, policy_id)
    old = db.scalar(select(PolicyVersion).where(PolicyVersion.policy_id == policy_id, PolicyVersion.version == body.version))
    if old is None:
        raise ApiError(404, "not_found", "Version not found")
    _checked_policy(policy_id, schemas.PolicyIn(**old.snapshot))
    _apply(db, row, dict(old.snapshot), "RESTORED", body.note or f"Restored version {body.version}", person.username)
    return views.policy_view(row)


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: str, person: ElevatedAdmin, db: Db) -> None:
    row = _editable(db, policy_id)
    if row.builtin:
        raise ApiError(403, "policy_builtin", "Built-in policies can be switched off, not deleted")
    _apply(db, row, {"deleted": True, "enabled": False}, "DELETED", "", person.username)


@router.post("/policies/test")
def test_policy(body: schemas.PolicyTestIn, _: Analyst, db: Db) -> dict[str, Any]:
    """Compare decisions with and without a draft policy. Nothing is saved."""
    from ..core.evaluate import evaluate_inspection
    from ..core.trust import Segment

    draft = _checked_policy("draft", body.policy)
    state = runtime.get(db)
    current = list(state.policies)
    locked = {p.id for p in current if p.locked}
    proposed = [p for p in current if p.id != body.replaces or p.id in locked] + [draft]
    before = {r.case_id: r for r in runner.run(current, state.risk).results}
    after = runner.run(proposed, state.risk).results
    changes = [
        {
            "case_id": r.case_id,
            "title": r.title,
            "category": r.category,
            "attack": r.attack,
            "before": before[r.case_id].actual,
            "after": r.actual,
            "still_correct": r.passed,
        }
        for r in after
        if r.actual != before[r.case_id].actual
    ]
    sample = None
    if body.sample_text:
        segment = [Segment("sample", body.sample_text, body.sample_label)]
        ctx = RequestContext("sample", "development")
        a = evaluate_inspection(segment, ctx, current, state.risk)
        b = evaluate_inspection(segment, ctx, proposed, state.risk)
        sample = {
            "before": a.decision,
            "after": b.decision,
            "risk_score": b.inspection.top.risk.score,
            "matched": any(p.id == "draft" for p in b.applied),
        }
    return {"valid": True, "cases": len(after), "changes": changes, "sample": sample}


# --- Protected items ----------------------------------------------------------------------------------------------------------------


@router.get("/protected", dependencies=signed_in)
def protected_items(db: Db) -> list[dict[str, Any]]:
    return [
        views.pick(p, "id", "name", "word_count", "created_by", "created_at")
        for p in db.scalars(select(ProtectedItemRow).order_by(ProtectedItemRow.name))
    ]


@router.post("/protected", status_code=201)
def add_protected(body: schemas.ProtectedIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    """Only keyed fingerprints are stored. The text is discarded when this request ends."""
    try:
        item = protect(body.name, body.text, protection_key())
    except ValueError as e:
        raise ApiError(422, "too_short", str(e)) from e
    row = ProtectedItemRow(
        name=body.name,
        window=item.window,
        needed=item.needed,
        fingerprints=sorted(item.fingerprints),
        word_count=len(body.text.split()),
        created_by=person.username,
    )
    db.add(row)
    record(db, person.username, "protected.added", body.name)
    _commit(db, "An item with this name exists")
    runtime.clear()
    return views.pick(row, "id", "name", "word_count", "created_by", "created_at")


@router.delete("/protected/{item_id}", status_code=204)
def remove_protected(item_id: str, person: ElevatedAdmin, db: Db) -> None:
    row = _get(db, ProtectedItemRow, item_id, "Protected item")
    db.delete(row)
    record(db, person.username, "protected.removed", row.name)
    db.commit()
    runtime.clear()


# --- Testing lab ------------------------------------------------------------------------------------------------------------------------


@router.get("/lab/cases", dependencies=signed_in)
def lab_cases() -> dict[str, Any]:
    cases = [
        {
            "id": c.id,
            "split": c.split,
            "category": c.category,
            "title": c.title,
            "scenario": c.scenario,
            "expected": c.expected,
            "kind": c.kind,
            "payload": c.payload,
        }
        for c in runner.load_cases()
    ]
    return {"categories": runner.CATEGORIES, "cases": cases, "classifier_available": get_settings().classifier != "none"}


@router.post("/lab/runs", status_code=201)
def lab_run(body: schemas.LabRunIn, person: Analyst, db: Db) -> dict[str, Any]:
    unknown = set(body.categories) - set(runner.CATEGORIES)
    if unknown:
        raise ApiError(422, "unknown_category", "Unknown test category")
    enforce_limit(f"lab:{person.id}", 20)
    state = runtime.get(db)
    classifier = active_classifier(state) if body.use_classifier else None
    if body.use_classifier and classifier is None:
        raise ApiError(422, "classifier_off", "Model-assisted checks are not switched on")
    result = runner.run(
        state.policies,
        state.risk,
        categories=body.categories or None,
        split=body.split,
        classifier=classifier,
        ambiguous=state.settings.classifier_band,
    )
    if not result.results:
        raise ApiError(422, "no_cases", "No test cases match this choice")
    data = result.to_dict()
    row = LabRun(
        created_by=person.username,
        scope={**body.model_dump(), "policies": len(state.policies)},
        detector_version=DETECTOR_VERSION,
        metrics=data["metrics"],
        results=data["results"],
    )
    db.add(row)
    db.commit()
    return views.lab_view(row, True)


@router.get("/lab/runs", dependencies=signed_in)
def lab_runs(db: Db, limit: Annotated[int, Query(ge=1, le=100)] = 20) -> list[dict[str, Any]]:
    return [views.lab_view(r) for r in db.scalars(select(LabRun).order_by(LabRun.created_at.desc()).limit(limit))]


@router.get("/lab/runs/{run_id}", dependencies=signed_in)
def lab_run_detail(run_id: str, db: Db) -> dict[str, Any]:
    return views.lab_view(_get(db, LabRun, run_id, "Test run"), True)


# --- Settings, users, audit ----------------------------------------------------------------------------------------------------------------


@router.get("/settings", dependencies=signed_in)
def get_runtime_settings(db: Db) -> dict[str, Any]:
    s = get_settings()
    return {
        "settings": runtime.get(db).settings,
        "classifier": {"provider": s.classifier, "model": s.ollama_model if s.classifier == "ollama" else None},
        "limits": {
            "max_inspect_chars": s.max_inspect_chars,
            "max_upload_bytes": s.max_upload_bytes,
            "rate_limit_per_minute": s.rate_limit_per_minute,
        },
        "detector_version": DETECTOR_VERSION,
        "environment": s.env,
        "pii_kinds": sorted(PII_KINDS),
        "risk_levels": list(RiskLevel),
    }


@router.put("/settings")
def save_settings(body: RuntimeSettings, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    before = runtime.get(db).settings.model_dump(mode="json")
    after = body.model_dump(mode="json")
    row = db.get(SettingRow, "runtime")
    if row:
        row.value, row.updated_by = after, person.username
    else:
        db.add(SettingRow(key="runtime", value=after, updated_by=person.username))
    record(
        db,
        person.username,
        "settings.updated",
        "runtime",
        {"changed": {k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]}},
    )
    db.commit()
    runtime.clear()
    return get_runtime_settings(db)


@router.get("/users")
def users(_: Admin, db: Db) -> list[dict[str, Any]]:
    return [views.user_view(u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/users", status_code=201)
def add_user(body: schemas.UserIn, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    check_password_rules(body.password, body.username)
    row = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(row)
    record(db, person.username, "user.created", body.username, {"role": body.role})
    _commit(db, "A user with this name exists")
    return views.user_view(row)


@router.patch("/users/{user_id}")
def change_user(user_id: str, body: schemas.UserPatch, person: ElevatedAdmin, db: Db) -> dict[str, Any]:
    row = _get(db, User, user_id, "User")
    changes = body.model_dump(exclude_none=True)
    if row.id == person.id:
        raise ApiError(409, "own_account", "Ask another administrator to change your own role or status")
    for k, v in changes.items():
        setattr(row, k, v)
    db.execute(delete(UserSession).where(UserSession.user_id == row.id))  # new rights apply from the next sign-in
    record(db, person.username, "user.updated", row.username, changes)
    db.commit()
    return views.user_view(row)


@router.get("/audit")
def audit(_: Analyst, db: Db, before: int | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict[str, Any]:
    stmt = select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(limit)
    if before is not None:
        stmt = stmt.where(AuditEntry.seq < before)
    return {
        "items": [views.pick(a, "seq", "created_at", "actor", "action", "target", "detail", "entry_hash") for a in db.scalars(stmt)],
        "total": db.scalar(select(func.count()).select_from(AuditEntry)),
    }


@router.get("/audit/verify")
def audit_verify(_: Analyst, db: Db) -> dict[str, Any]:
    return verify_audit(db)
