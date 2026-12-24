"""Routes for applications. All of them need an API key, except health."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from sqlalchemy import select, text

from .. import __version__, schemas
from ..config import get_settings
from ..core.trust import TrustLabel
from ..core.types import DETECTOR_VERSION
from ..errors import ApiError
from ..models import Approval, SecurityEvent
from ..security import COOKIE, AppCaller, Db, authenticate_key, current_person, require_scope
from ..services import documents, gateway
from .views import document_view, event_view

router = APIRouter()


@router.get("/health", tags=["gateway"])
def health(db: Db) -> dict[str, Any]:
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        raise ApiError(503, "database_unavailable", "The database cannot be reached") from e
    return {"status": "ok", "version": __version__, "detector_version": DETECTOR_VERSION}


@router.post("/inspect", response_model=schemas.InspectOut, tags=["gateway"])
def inspect(body: schemas.InspectIn, db: Db, caller: Annotated[AppCaller, Depends(require_scope("inspect"))]) -> schemas.InspectOut:
    """Evaluate content before a model reads it."""
    return gateway.inspect(db, caller, body)


@router.post("/authorize", response_model=schemas.AuthorizeOut, tags=["gateway"])
def authorize(body: schemas.AuthorizeIn, db: Db, caller: Annotated[AppCaller, Depends(require_scope("authorize"))]) -> schemas.AuthorizeOut:
    """Decide whether an agent may run a tool. The gateway decides only, it never runs the tool."""
    return gateway.authorize(db, caller, body)


@router.post("/output/check", response_model=schemas.OutputOut, tags=["gateway"])
def output_check(body: schemas.OutputIn, db: Db, caller: Annotated[AppCaller, Depends(require_scope("output"))]) -> schemas.OutputOut:
    """Check model output for secrets, personal data and protected text."""
    return gateway.check_output(db, caller, body)


@router.get("/approvals/{approval_id}", response_model=schemas.ApprovalStatus, tags=["gateway"])
def approval_status(approval_id: str, db: Db, caller: Annotated[AppCaller, Depends(require_scope("authorize"))]) -> schemas.ApprovalStatus:
    row = db.get(Approval, approval_id)
    if row is None or row.application_id != caller.application_id:
        raise ApiError(404, "not_found", "Approval not found")
    return schemas.ApprovalStatus(id=row.id, status=row.status, expires_at=row.expires_at)


@router.get("/events", tags=["gateway"])
def events(
    request: Request,
    db: Db,
    after: int | None = None,
    before: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    decision: Annotated[list[str] | None, Query()] = None,
    kind: Annotated[list[str] | None, Query()] = None,
    category: str | None = None,
    review: str | None = None,
    source: str = "LIVE",
    search: Annotated[str | None, Query(max_length=100)] = None,
) -> dict[str, Any]:
    """Newest first. API keys see their own application, signed-in people see all applications."""
    stmt = select(SecurityEvent)
    if request.cookies.get(COOKIE) and "authorization" not in request.headers and "x-api-key" not in request.headers:
        current_person(request, db)
    else:
        caller = authenticate_key(request, db)
        if "events:read" not in caller.scopes:
            raise ApiError(403, "missing_scope", "This API key does not have the events:read scope")
        stmt = stmt.where(SecurityEvent.application_id == caller.application_id)
    if source != "ALL":
        stmt = stmt.where(SecurityEvent.source == source)
    if after is not None:
        stmt = stmt.where(SecurityEvent.seq > after)
    if before is not None:
        stmt = stmt.where(SecurityEvent.seq < before)
    if decision:
        stmt = stmt.where(SecurityEvent.decision.in_(decision))
    if kind:
        stmt = stmt.where(SecurityEvent.kind.in_(kind))
    if category:
        stmt = stmt.where(SecurityEvent.categories.contains([category]))
    if review:
        stmt = stmt.where(SecurityEvent.review_status == review)
    if search:
        needle = search.strip()
        stmt = stmt.where(
            (SecurityEvent.request_id == needle)
            | SecurityEvent.application_name.icontains(needle, autoescape=True)
            | SecurityEvent.agent_name.icontains(needle, autoescape=True)
            | SecurityEvent.tool_name.icontains(needle, autoescape=True)
        )
    rows = db.scalars(stmt.order_by(SecurityEvent.seq.desc()).limit(limit + 1)).all()
    return {"items": [event_view(e) for e in rows[:limit]], "has_more": len(rows) > limit}


Docs = Annotated[AppCaller, Depends(require_scope("documents"))]


def read_upload(file: UploadFile) -> bytes:
    limit = get_settings().max_upload_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise ApiError(413, "file_too_large", f"Files can be at most {limit // 1_000_000} MB")
    if not data:
        raise ApiError(422, "document_empty", "The file is empty")
    return data


@router.post("/documents", tags=["documents"], status_code=201)
def upload(
    db: Db,
    caller: Docs,
    file: Annotated[UploadFile, File()],
    title: Annotated[str, Form(max_length=300)] = "",
    source_uri: Annotated[str, Form(max_length=1000)] = "",
    trust_label: Annotated[TrustLabel, Form()] = TrustLabel.UNTRUSTED_DOCUMENT,
) -> dict[str, Any]:
    if trust_label not in (TrustLabel.UNTRUSTED_DOCUMENT, TrustLabel.UNTRUSTED_WEB_CONTENT, TrustLabel.TRUSTED_INTERNAL_DATA):
        raise ApiError(422, "invalid_label", "Documents are data. They cannot be labelled as instructions")
    name = file.filename or "document"
    doc, created = documents.ingest(
        db,
        caller,
        data=read_upload(file),
        filename=name,
        title=title or name,
        source_uri=source_uri,
        label=trust_label,
        added_by=caller.name,
    )
    return {**document_view(doc), "created": created}


@router.post("/documents/text", tags=["documents"], status_code=201)
def add_text(body: schemas.DocumentTextIn, db: Db, caller: Docs) -> dict[str, Any]:
    """Add text, Markdown or page HTML that your application already fetched. The gateway never fetches addresses itself."""
    doc, created = documents.ingest(
        db,
        caller,
        data=body.text.encode(),
        filename={"txt": "a.txt", "markdown": "a.md", "html": "a.html"}[body.format],
        title=body.title,
        source_uri=body.source_uri,
        label=TrustLabel(body.trust_label),
        added_by=caller.name,
    )
    return {**document_view(doc), "created": created}


@router.post("/documents/retrieve", tags=["documents"])
def retrieve(body: schemas.RetrieveIn, db: Db, caller: Docs) -> dict[str, Any]:
    return documents.retrieve(db, caller, body.query, body.limit, body.document_ids)
