"""Database tables. Request content is not stored: events and segments keep hashes, labels and redacted excerpts.

The exception is ``document_chunks``, which holds ingested document text because retrieval has to return it.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, Computed, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(10)}"


def now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), dict[str, Any]: JSONB, list[Any]: JSONB}


def _pk(prefix: str) -> Mapped[str]:
    return mapped_column(String(32), primary_key=True, default=lambda: new_id(prefix))


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = _pk("usr")
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_seen_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    elevated_until: Mapped[datetime]
    user: Mapped[User] = relationship(lazy="joined")


class Application(Base):
    __tablename__ = "applications"
    id: Mapped[str] = _pk("app")
    name: Mapped[str] = mapped_column(String(80), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    environment: Mapped[str] = mapped_column(String(32), default="production")
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(default=now)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = _pk("key")
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    key_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list[Any]]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    application: Mapped[Application] = relationship(lazy="joined")


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("application_id", "name"),)
    id: Mapped[str] = _pk("agt")
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(500), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=now)


class Tool(Base):
    __tablename__ = "tools"
    id: Mapped[str] = _pk("tol")
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    sensitivity: Mapped[str] = mapped_column(String(10))
    side_effects: Mapped[bool] = mapped_column(Boolean)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    parameters: Mapped[list[Any]]
    created_at: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


class ToolGrant(Base):
    __tablename__ = "tool_grants"
    __table_args__ = (UniqueConstraint("agent_id", "tool_id"),)
    id: Mapped[str] = _pk("grt")
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    tool_id: Mapped[str] = mapped_column(ForeignKey("tools.id", ondelete="CASCADE"), index=True)
    limits: Mapped[dict[str, Any]]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (Index("ix_approvals_status", "status", "requested_at"),)
    id: Mapped[str] = _pk("apr")
    request_id: Mapped[str] = mapped_column(String(32))
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    application_name: Mapped[str] = mapped_column(String(80))
    agent_name: Mapped[str] = mapped_column(String(80))
    tool_name: Mapped[str] = mapped_column(String(64))
    arguments_hash: Mapped[str] = mapped_column(String(64))
    arguments: Mapped[dict[str, Any]]  # redacted
    origin_label: Mapped[str] = mapped_column(String(32))
    reasons: Mapped[list[Any]]
    status: Mapped[str] = mapped_column(String(12), default="PENDING")  # PENDING APPROVED REJECTED USED
    requested_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None]
    note: Mapped[str | None] = mapped_column(String(500))


class PolicyRow(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(1000), default="")
    kind: Mapped[str] = mapped_column(String(12))
    scopes: Mapped[list[Any]]
    effect: Mapped[str] = mapped_column(String(24))
    conditions: Mapped[dict[str, Any]]
    recommended_action: Mapped[str] = mapped_column(String(500), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    locked: Mapped[bool] = mapped_column(Boolean, default=False)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    version: Mapped[int] = mapped_column(Integer, default=1)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(default=now)


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"))
    version: Mapped[int]
    change: Mapped[str] = mapped_column(String(16))  # CREATED UPDATED RESTORED DELETED SEEDED
    note: Mapped[str] = mapped_column(String(500), default="")
    snapshot: Mapped[dict[str, Any]]
    changed_by: Mapped[str] = mapped_column(String(64))
    changed_at: Mapped[datetime] = mapped_column(default=now)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_events_time", "created_at"),
        Index("ix_events_app_time", "application_id", "created_at"),
        Index("ix_events_decision_time", "decision", "created_at"),
    )
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(32), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    kind: Mapped[str] = mapped_column(String(12))  # INSPECT TOOL OUTPUT DOCUMENT RETRIEVE
    source: Mapped[str] = mapped_column(String(8), default="LIVE")  # LIVE or CONSOLE
    application_id: Mapped[str] = mapped_column(String(32))
    application_name: Mapped[str] = mapped_column(String(80))
    agent_name: Mapped[str | None] = mapped_column(String(80))
    tool_name: Mapped[str | None] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(24))
    risk_score: Mapped[int]
    risk_level: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10), default="LOW")
    categories: Mapped[list[Any]]
    source_labels: Mapped[list[Any]]
    reasons: Mapped[list[Any]]
    evidence: Mapped[list[Any]]  # redacted excerpts, or empty when evidence is switched off
    policies: Mapped[list[Any]]
    detail: Mapped[dict[str, Any]]
    content_hash: Mapped[str | None] = mapped_column(String(64))
    content_length: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    review_status: Mapped[str] = mapped_column(String(16), default="NONE")  # NONE PENDING CONFIRMED FALSE_POSITIVE
    review_note: Mapped[str | None] = mapped_column(String(500))
    reviewed_by: Mapped[str | None] = mapped_column(String(64))
    reviewed_at: Mapped[datetime | None]


class SegmentRow(Base):
    """Provenance only. The content itself is not kept, just its hash."""

    __tablename__ = "segments"
    __table_args__ = (Index("ix_segments_app_hash", "application_id", "content_hash"), Index("ix_segments_time", "created_at"))
    id: Mapped[str] = _pk("seg")
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    request_id: Mapped[str] = mapped_column(String(32))
    document_id: Mapped[str | None] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    content_hash: Mapped[str] = mapped_column(String(64))
    declared_label: Mapped[str] = mapped_column(String(32))
    effective_label: Mapped[str] = mapped_column(String(32))
    taint: Mapped[list[Any]]
    operation: Mapped[str] = mapped_column(String(16))
    parent_ids: Mapped[list[Any]]
    origin: Mapped[dict[str, Any]]
    decision: Mapped[str] = mapped_column(String(24))
    created_at: Mapped[datetime] = mapped_column(default=now)


class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (Index("ix_documents_app_hash", "application_id", "sha256"),)
    id: Mapped[str] = _pk("doc")
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(300))
    source_type: Mapped[str] = mapped_column(String(12))
    source_uri: Mapped[str] = mapped_column(String(1000), default="")
    trust_label: Mapped[str] = mapped_column(String(32))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int]
    status: Mapped[str] = mapped_column(String(12))  # AVAILABLE QUARANTINED BLOCKED RELEASED
    risk_score: Mapped[int]
    risk_level: Mapped[str] = mapped_column(String(10))
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata")
    active_content: Mapped[list[Any]]
    chunk_count: Mapped[int]
    flagged_count: Mapped[int]
    detector_version: Mapped[str] = mapped_column(String(20))
    added_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(default=now)
    reviewed_by: Mapped[str | None] = mapped_column(String(64))
    reviewed_at: Mapped[datetime | None]
    review_note: Mapped[str | None] = mapped_column(String(500))


class DocumentChunk(Base):
    __tablename__ = "document_chunks"
    __table_args__ = (Index("ix_chunks_search", "search", postgresql_using="gin"),)
    segment_id: Mapped[str] = mapped_column(ForeignKey("segments.id", ondelete="CASCADE"), primary_key=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    ordinal: Mapped[int]
    location: Mapped[str] = mapped_column(String(120), default="")
    hidden: Mapped[bool] = mapped_column(Boolean, default=False)
    text: Mapped[str] = mapped_column(Text)
    flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_score: Mapped[int]
    reasons: Mapped[list[Any]]
    search: Mapped[Any] = mapped_column(TSVECTOR, Computed("to_tsvector('english', text)", persisted=True), deferred=True)


class ProtectedItemRow(Base):
    __tablename__ = "protected_items"
    id: Mapped[str] = _pk("prt")
    name: Mapped[str] = mapped_column(String(80), unique=True)
    window: Mapped[int]
    needed: Mapped[int]
    fingerprints: Mapped[list[Any]]
    word_count: Mapped[int]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now)


class LabRun(Base):
    __tablename__ = "lab_runs"
    id: Mapped[str] = _pk("lab")
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    scope: Mapped[dict[str, Any]]
    detector_version: Mapped[str] = mapped_column(String(20))
    metrics: Mapped[dict[str, Any]]
    results: Mapped[list[Any]]


class SettingRow(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[dict[str, Any]]
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


class AuditEntry(Base):
    __tablename__ = "audit_log"
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(default=now, server_default=func.now())
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(60), index=True)
    target: Mapped[str] = mapped_column(String(120), default="")
    detail: Mapped[dict[str, Any]]
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))
