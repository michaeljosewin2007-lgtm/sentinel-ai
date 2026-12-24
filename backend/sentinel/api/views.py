"""Plain dictionaries for dashboard responses."""

from __future__ import annotations

from typing import Any

from ..models import Agent, ApiKey, Application, Approval, Document, DocumentChunk, LabRun, PolicyRow, SecurityEvent, Tool, ToolGrant, User


def pick(row: Any, *names: str) -> dict[str, Any]:
    return {n: getattr(row, n) for n in names}


def event_view(e: SecurityEvent) -> dict[str, Any]:
    return pick(
        e,
        "seq",
        "request_id",
        "created_at",
        "kind",
        "source",
        "application_name",
        "agent_name",
        "tool_name",
        "decision",
        "risk_score",
        "risk_level",
        "confidence",
        "categories",
        "source_labels",
        "reasons",
        "evidence",
        "policies",
        "detail",
        "content_length",
        "latency_ms",
        "review_status",
        "review_note",
        "reviewed_by",
        "reviewed_at",
    )


def document_view(d: Document) -> dict[str, Any]:
    return {
        **pick(
            d,
            "id",
            "title",
            "source_type",
            "source_uri",
            "trust_label",
            "size_bytes",
            "status",
            "risk_score",
            "risk_level",
            "active_content",
            "chunk_count",
            "flagged_count",
            "detector_version",
            "added_by",
            "created_at",
            "reviewed_by",
            "reviewed_at",
            "review_note",
        ),
        "metadata": d.metadata_,
    }


def chunk_view(c: DocumentChunk) -> dict[str, Any]:
    return pick(c, "segment_id", "ordinal", "location", "hidden", "text", "flagged", "risk_score", "reasons")


def policy_view(p: PolicyRow) -> dict[str, Any]:
    return pick(
        p,
        "id",
        "name",
        "description",
        "kind",
        "scopes",
        "effect",
        "conditions",
        "recommended_action",
        "enabled",
        "locked",
        "builtin",
        "version",
        "updated_by",
        "updated_at",
    )


def approval_view(a: Approval) -> dict[str, Any]:
    return pick(
        a,
        "id",
        "request_id",
        "application_name",
        "agent_name",
        "tool_name",
        "arguments",
        "origin_label",
        "reasons",
        "status",
        "requested_at",
        "expires_at",
        "decided_by",
        "decided_at",
        "note",
    )


def user_view(u: User) -> dict[str, Any]:
    return pick(u, "id", "username", "role", "disabled", "created_at", "last_login_at")


def application_view(a: Application) -> dict[str, Any]:
    return pick(a, "id", "name", "description", "environment", "disabled", "created_at")


def key_view(k: ApiKey) -> dict[str, Any]:
    return pick(
        k, "id", "application_id", "name", "prefix", "scopes", "created_by", "created_at", "expires_at", "last_used_at", "revoked_at"
    )


def agent_view(a: Agent) -> dict[str, Any]:
    return pick(a, "id", "application_id", "name", "description", "enabled", "created_at")


def tool_view(t: Tool) -> dict[str, Any]:
    return pick(t, "id", "name", "description", "sensitivity", "side_effects", "requires_approval", "enabled", "parameters", "updated_at")


def grant_view(g: ToolGrant) -> dict[str, Any]:
    return pick(g, "id", "agent_id", "tool_id", "limits", "created_by", "created_at")


def lab_view(r: LabRun, results: bool = False) -> dict[str, Any]:
    out = pick(r, "id", "created_at", "created_by", "scope", "detector_version", "metrics")
    return {**out, "results": r.results} if results else out
