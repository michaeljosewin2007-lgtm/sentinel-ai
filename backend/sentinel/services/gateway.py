"""The gateway: resolves provenance, runs the engines, applies policies and records what happened."""

from __future__ import annotations

import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import schemas as api
from ..config import get_settings
from ..core.evaluate import evaluate_inspection, evaluate_output
from ..core.output import inspect_output
from ..core.policy import Applied
from ..core.sensitive import scrub
from ..core.tools import GrantLimits, ParamSpec, ToolCall, ToolDef, arguments_hash, evaluate_call
from ..core.trust import (
    PROFILES,
    UNTRUSTED_SOURCES,
    Authority,
    ParentRef,
    Segment,
    TrustLabel,
    content_hash,
    least_trusted,
    render_safe_context,
    resolve_label,
)
from ..core.types import Decision, Finding, RequestContext, RiskLevel
from ..errors import ApiError
from ..models import Agent, Approval, SecurityEvent, SegmentRow, Tool, ToolGrant, new_id, now
from ..security import AppCaller, keyed_hash, limiter
from .runtime import RuntimeState, active_classifier, protection_key, runtime
from .safe import clean_text, safe_json

_DEFAULT_ACTION = {
    Decision.ALLOW: "Continue.",
    Decision.ALLOW_WITH_WARNING: "Continue, but treat the result with care and keep later checks in place.",
    Decision.REQUIRE_REVIEW: "Hold this until a person has reviewed it.",
    Decision.BLOCK: "Stop. Do not process this content or action.",
}
_SHORT = 40  # shorter content repeats by chance, so it is not used to recognise earlier sightings


def fingerprint(content: str) -> str:
    """Recognises repeated content. Keyed, because a plain hash of a short message can be found by guessing."""
    return keyed_hash(content_hash(content), "content")


def reasons_of(findings: Iterable[Finding], minimum: float = 0.1, limit: int = 12) -> list[api.Reason]:
    shown = [f for f in findings if f.contribution >= minimum][:limit]
    return [
        api.Reason(
            code=f.rule_id,
            category=str(f.category),
            layer=str(f.layer),
            message=scrub(f.reason),
            segment_id=f.segment_id,
            strength="strong" if f.contribution >= 0.6 else "moderate" if f.contribution >= 0.3 else "weak",
            notes=list(f.notes),
        )
        for f in shown
    ]


def evidence_of(findings: Iterable[Finding], state: RuntimeState, minimum: float = 0.1, limit: int = 8) -> list[api.Evidence]:
    pii = state.settings.redact_personal_data
    return [
        api.Evidence(segment_id=f.segment_id, code=f.rule_id, found_in=f.view, excerpt=clean_text(scrub(f.evidence, pii=pii)))
        for f in findings
        if f.evidence and f.contribution >= minimum
    ][:limit]


def policy_refs(applied: Sequence[Applied]) -> list[api.PolicyRef]:
    return [api.PolicyRef(id=a.id, name=a.name, version=a.version, effect=a.effect, exception=a.exception) for a in applied]


def action_for(decision: Decision, applied: Sequence[Applied]) -> str:
    return next((a.recommended_action for a in applied if a.effect is decision and a.recommended_action), _DEFAULT_ACTION[decision])


@dataclass(slots=True)
class EventData:
    kind: str
    decision: Decision
    risk_score: int
    risk_level: RiskLevel
    confidence: str
    reasons: list[api.Reason]
    evidence: list[api.Evidence]
    policies: list[api.PolicyRef]
    labels: list[str]
    detail: dict[str, Any]
    agent: str | None = None
    tool: str | None = None
    content_hash: str | None = None
    content_length: int = 0
    latency_ms: float = 0


def record_event(db: Session, caller: AppCaller, state: RuntimeState, request_id: str, data: EventData) -> SecurityEvent:
    pii = state.settings.redact_personal_data
    keep = state.settings.evidence_mode == "redacted"
    event = SecurityEvent(
        request_id=request_id,
        created_at=now(),
        kind=data.kind,
        source=caller.source,
        application_id=caller.application_id,
        application_name=caller.name,
        agent_name=data.agent,
        tool_name=clean_text(data.tool)[:64] if data.tool else None,
        decision=str(data.decision),
        risk_score=data.risk_score,
        risk_level=str(data.risk_level),
        confidence=data.confidence,
        categories=sorted({r.category for r in data.reasons}),
        source_labels=sorted(set(data.labels)),
        reasons=safe_json([r.model_dump() for r in data.reasons], pii=pii),
        evidence=safe_json([e.model_dump() for e in data.evidence], pii=pii) if keep else [],
        policies=[p.model_dump(mode="json") for p in data.policies],
        detail=safe_json(data.detail, pii=pii),
        content_hash=data.content_hash,
        content_length=data.content_length,
        latency_ms=round(data.latency_ms),
        review_status="PENDING" if data.decision in (Decision.REQUIRE_REVIEW, Decision.BLOCK) else "NONE",
    )
    db.add(event)
    return event


# --- Provenance ----------------------------------------------------------------------------------------------


def load_segments(db: Session, caller: AppCaller, ids: Sequence[str]) -> dict[str, SegmentRow]:
    if not ids:
        return {}
    rows = db.scalars(select(SegmentRow).where(SegmentRow.application_id == caller.application_id, SegmentRow.id.in_(set(ids))))
    return {r.id: r for r in rows}


def _ref(row: SegmentRow) -> ParentRef:
    return ParentRef(TrustLabel(row.effective_label), frozenset(TrustLabel(t) for t in row.taint))


def _known_or_error(db: Session, caller: AppCaller, ids: Sequence[str]) -> list[SegmentRow]:
    rows = load_segments(db, caller, ids)
    missing = sorted(set(ids) - set(rows))
    if missing:
        raise ApiError(422, "unknown_segment", f"Unknown segment {missing[0]}. Use the segment_id values the gateway returned")
    return list(rows.values())


def resolve_segments(db: Session, caller: AppCaller, items: Sequence[api.SegmentIn]) -> list[Segment]:
    stored = load_segments(db, caller, [p for s in items for p in s.parent_ids])
    hashes = {i: fingerprint(s.content) for i, s in enumerate(items) if len(s.content) >= _SHORT}
    seen: dict[str, set[TrustLabel]] = {}
    if hashes:
        rows = db.execute(
            select(SegmentRow.content_hash, SegmentRow.effective_label)
            .distinct()
            .where(
                SegmentRow.application_id == caller.application_id,
                SegmentRow.content_hash.in_(set(hashes.values())),
                SegmentRow.effective_label.in_([str(x) for x in UNTRUSTED_SOURCES]),
            )
        )
        for digest, label in rows:
            seen.setdefault(digest, set()).add(TrustLabel(label))

    local: dict[str, ParentRef] = {}
    out: list[Segment] = []
    for i, item in enumerate(items):
        parents, unresolved = [], 0
        for pid in item.parent_ids:
            if pid in local:
                parents.append(local[pid])
            elif pid in stored:
                parents.append(_ref(stored[pid]))
            else:
                unresolved += 1
        resolution = resolve_label(
            item.trust_label,
            can_assert_trusted=caller.can_assert_trusted,
            parents=parents,
            seen_as=seen.get(hashes.get(i, ""), ()),
            unresolved_parents=unresolved,
        )
        segment = Segment(
            new_id("seg"),
            item.content,
            item.trust_label,
            item.origin.model_dump(exclude_defaults=True),
            tuple(item.parent_ids),
            item.operation,
            resolution,
        )
        if item.id:
            local[item.id] = ParentRef(resolution.effective, resolution.taint)
        out.append(segment)
    return out


def store_segments(
    db: Session,
    caller: AppCaller,
    request_id: str,
    segments: Iterable[Segment],
    decisions: dict[str, Decision],
    document_id: str | None = None,
) -> None:
    for s in segments:
        db.add(
            SegmentRow(
                id=s.id,
                application_id=caller.application_id,
                request_id=request_id,
                document_id=document_id,
                content_hash=fingerprint(s.content),
                declared_label=str(s.label),
                effective_label=str(s.effective),
                taint=sorted(map(str, s.taint)),
                operation=s.operation,
                parent_ids=list(s.parent_ids),
                origin=safe_json(s.origin),
                decision=str(decisions.get(s.id, Decision.ALLOW)),
            )
        )


# --- Inspect --------------------------------------------------------------------------------------------------


def request_context(db: Session, caller: AppCaller, body: api.InspectIn) -> RequestContext:
    names = tuple(dict.fromkeys(body.tools))
    if body.agent and not names:
        names = tuple(
            db.scalars(
                select(Tool.name)
                .join(ToolGrant, ToolGrant.tool_id == Tool.id)
                .join(Agent, Agent.id == ToolGrant.agent_id)
                .where(Agent.application_id == caller.application_id, Agent.name == body.agent)
            )
        )
    tools = [_tool_def(t) for t in db.scalars(select(Tool).where(Tool.name.in_(names)))] if names else []
    top = max((t.sensitivity for t in tools), key=lambda s: s.order, default=None)
    return RequestContext(caller.name, caller.environment, names, top, any(t.needs_approval for t in tools), body.data_sensitivity)


def inspect(db: Session, caller: AppCaller, body: api.InspectIn) -> api.InspectOut:
    started = time.perf_counter()
    items = body.segments or [api.SegmentIn(content=body.text or "", trust_label=TrustLabel.USER_INPUT)]
    size = sum(len(s.content) for s in items)
    if size > get_settings().max_inspect_chars:
        raise ApiError(413, "content_too_large", f"At most {get_settings().max_inspect_chars} characters can be inspected at once")
    state = runtime.get(db)
    segments = resolve_segments(db, caller, items)
    verdict = evaluate_inspection(
        segments, request_context(db, caller, body), state.policies, state.risk, active_classifier(state), state.settings.classifier_band
    )
    request_id = new_id("req")
    store_segments(db, caller, request_id, segments, verdict.by_segment)

    results = verdict.inspection.segments
    findings = sorted((f for r in results for f in r.findings), key=lambda f: f.contribution, reverse=True)
    top = verdict.inspection.top
    model_check = max((r for r in results if r.classifier), key=lambda r: r.risk.score, default=None)
    latency = (time.perf_counter() - started) * 1000
    base = {
        "request_id": request_id,
        "decision": verdict.decision,
        "risk_score": top.risk.score,
        "risk_level": top.risk.level,
        "confidence": str(top.risk.confidence),
        "reasons": reasons_of(findings),
        "evidence": evidence_of(findings, state),
        "policies_applied": policy_refs(verdict.applied),
        "recommended_action": action_for(verdict.decision, verdict.applied),
        "timestamp": now(),
        "latency_ms": round(latency, 2),
    }
    held = [s.id for s in segments if verdict.by_segment[s.id].strictness >= Decision.REQUIRE_REVIEW.strictness]
    out = api.InspectOut(
        **base,
        explanation=top.risk.explanation,
        model_check=model_check.classifier if model_check else None,
        risk_factors=[api.RiskFactor(name=f.name, level=f.level, points=f.points, explanation=f.explanation) for f in top.risk.factors],
        segments=[
            api.SegmentOut(
                id=item.id,
                segment_id=s.id,
                declared_label=s.label,
                effective_label=s.effective,
                tainted_by=sorted(s.taint),
                label_adjustments=[a.reason for a in s.resolution.adjustments] if s.resolution else [],
                decision=verdict.by_segment[s.id],
                risk_score=r.risk.score,
                risk_level=r.risk.level,
                may_instruct=PROFILES[s.effective].authority is Authority.INSTRUCT,
            )
            for item, s, r in zip(items, segments, results, strict=True)
        ],
        safe_context=render_safe_context(segments, held) if body.include_safe_context else None,
    )
    adjusted = [a.code for s in segments if s.resolution for a in s.resolution.adjustments]
    record_event(
        db,
        caller,
        state,
        request_id,
        EventData(
            "INSPECT",
            verdict.decision,
            top.risk.score,
            top.risk.level,
            str(top.risk.confidence),
            out.reasons,
            out.evidence,
            out.policies_applied,
            [str(s.effective) for s in segments],
            {
                "segments": len(segments),
                "label_adjustments": adjusted,
                "model_check": out.model_check,
                "explanation": top.risk.explanation,
                "layers_ms": {k: round(v, 1) for k, v in verdict.inspection.layer_ms.items()},
            },
            agent=body.agent,
            content_hash=fingerprint(top.segment.content),
            content_length=size,
            latency_ms=latency,
        ),
    )
    db.commit()
    return out


# --- Authorize --------------------------------------------------------------------------------------------------


def _tool_def(row: Tool) -> ToolDef:
    return ToolDef(
        row.name,
        RiskLevel(row.sensitivity),
        row.side_effects,
        row.requires_approval,
        row.enabled,
        tuple(ParamSpec(**p) for p in row.parameters),
    )


def authorize(db: Session, caller: AppCaller, body: api.AuthorizeIn) -> api.AuthorizeOut:
    started = time.perf_counter()
    state = runtime.get(db)
    current = now()
    agent = db.scalar(select(Agent).where(Agent.application_id == caller.application_id, Agent.name == body.agent))
    tool = db.scalar(select(Tool).where(Tool.name == body.tool))
    grant = db.scalar(select(ToolGrant).where(ToolGrant.agent_id == agent.id, ToolGrant.tool_id == tool.id)) if agent and tool else None
    limits = GrantLimits(**grant.limits) if grant else None

    declared = resolve_label(body.origin, can_assert_trusted=caller.can_assert_trusted).effective
    origin_rows = _known_or_error(db, caller, body.origin_segment_ids)
    context_rows = _known_or_error(db, caller, body.context_segment_ids or [])
    # The least trusted of the claimed label and the recorded labels wins.
    origin = least_trusted([declared, *(TrustLabel(r.effective_label) for r in origin_rows)]) or declared
    taint = {TrustLabel(x) for r in [*origin_rows, *context_rows] for x in [r.effective_label, *r.taint]}
    flagged = any(r.decision != Decision.ALLOW for r in [*origin_rows, *context_rows])

    exceeded = bool(limits and limits.max_calls_per_minute and grant and limiter.hit(f"grant:{grant.id}", limits.max_calls_per_minute))
    digest = keyed_hash(arguments_hash(body.agent, body.tool, body.arguments), "arguments")
    approval = db.get(Approval, body.approval_id) if body.approval_id else None
    if approval and (approval.application_id != caller.application_id or approval.arguments_hash != digest):
        raise ApiError(422, "approval_mismatch", "This approval belongs to a different call")
    if body.approval_id and approval is None:
        raise ApiError(422, "approval_mismatch", "Unknown approval")

    def decide(approved: bool):
        return evaluate_call(
            ToolCall(
                body.agent,
                bool(agent and agent.enabled),
                body.tool,
                _tool_def(tool) if tool else None,
                limits,
                body.arguments,
                origin,
                frozenset(taint),
                flagged,
                approved,
                exceeded,
                caller.name,
                caller.environment,
            ),
            state.policies,
            state.risk,
        )

    approved = bool(approval and approval.status == "APPROVED" and approval.expires_at > current)
    result = decide(approved)
    if approved and approval and result.decision is not Decision.BLOCK:
        # One approval, one execution: only the request that flips the row may proceed.
        used = db.execute(update(Approval).where(Approval.id == approval.id, Approval.status == "APPROVED").values(status="USED"))
        if used.rowcount != 1:
            result = decide(False)
            approved = False
    checks = [api.Check(**c) for c in result.checks]
    decision = result.decision
    if body.approval_id and not approved:
        status = "expired" if approval and approval.status == "APPROVED" else (approval.status.lower() if approval else "unknown")
        checks.append(api.Check(check="approval_status", passed=False, detail=f"The approval is {status}"))
    if body.context_segment_ids is None and tool is not None and tool.side_effects:
        checks.append(
            api.Check(
                check="context_reported",
                passed=False,
                detail="The application did not say what the model had read. Send context_segment_ids",
            )
        )
        if decision is Decision.ALLOW:
            decision = Decision.ALLOW_WITH_WARNING

    request_id = new_id("req")
    pending = None
    if decision is Decision.REQUIRE_REVIEW and agent and tool:
        pending = db.scalar(
            select(Approval).where(
                Approval.application_id == caller.application_id,
                Approval.arguments_hash == digest,
                Approval.status == "PENDING",
                Approval.expires_at > current,
            )
        )
        if pending is None:
            pending = Approval(
                id=new_id("apr"),
                request_id=request_id,
                application_id=caller.application_id,
                application_name=caller.name,
                agent_name=body.agent,
                tool_name=body.tool,
                arguments_hash=digest,
                arguments=safe_json(result.safe_arguments, pii=False),
                origin_label=str(origin),
                reasons=[a.name for a in result.applied],
                requested_at=current,
                expires_at=current + timedelta(minutes=state.settings.approval_minutes),
            )
            db.add(pending)

    latency = (time.perf_counter() - started) * 1000
    out = api.AuthorizeOut(
        request_id=request_id,
        decision=decision,
        allowed=decision in (Decision.ALLOW, Decision.ALLOW_WITH_WARNING),
        risk_score=result.risk_score,
        risk_level=result.risk_level,
        confidence="HIGH",
        reasons=reasons_of(result.findings, 0.05),
        evidence=[],
        policies_applied=policy_refs(result.applied),
        recommended_action=action_for(decision, result.applied),
        timestamp=current,
        latency_ms=round(latency, 2),
        checks=checks,
        approval_id=pending.id if pending else None,
        approval_expires_at=pending.expires_at if pending else None,
    )
    record_event(
        db,
        caller,
        state,
        request_id,
        EventData(
            "TOOL",
            decision,
            result.risk_score,
            result.risk_level,
            "HIGH",
            out.reasons,
            [],
            out.policies_applied,
            [str(origin), *map(str, taint)],
            {
                "origin": str(origin),
                "argument_names": sorted(map(str, body.arguments))[:30],
                "failed_checks": [c.check for c in checks if not c.passed],
                "approval_id": pending.id if pending else body.approval_id,
                "approval_used": approved,
            },
            agent=body.agent,
            tool=body.tool,
            content_hash=digest,
            latency_ms=latency,
        ),
    )
    db.commit()
    return out


# --- Output check -----------------------------------------------------------------------------------------------


def check_output(db: Session, caller: AppCaller, body: api.OutputIn) -> api.OutputOut:
    started = time.perf_counter()
    if len(body.output) > get_settings().max_inspect_chars or sum(map(len, body.protected_context)) > get_settings().max_inspect_chars:
        raise ApiError(413, "content_too_large", f"At most {get_settings().max_inspect_chars} characters can be checked at once")
    state = runtime.get(db)
    parents = _known_or_error(db, caller, body.context_segment_ids)
    result = inspect_output(
        body.output,
        protected=state.protected,
        key=protection_key(),
        protected_context=body.protected_context,
        allowed_kinds=frozenset(body.allowed_kinds),
        allowed_hosts=state.settings.allowed_link_hosts,
        cfg=state.risk,
    )
    outcome = evaluate_output(result, state.policies, application=caller.name, environment=caller.environment)
    request_id = new_id("req")
    resolution = resolve_label(TrustLabel.MODEL_OUTPUT, can_assert_trusted=caller.can_assert_trusted, parents=[_ref(p) for p in parents])
    segment = Segment(new_id("seg"), body.output, TrustLabel.MODEL_OUTPUT, {}, tuple(body.context_segment_ids), "GENERATE", resolution)
    store_segments(db, caller, request_id, [segment], {segment.id: outcome.decision})
    latency = (time.perf_counter() - started) * 1000
    out = api.OutputOut(
        request_id=request_id,
        decision=outcome.decision,
        risk_score=result.risk.score,
        risk_level=result.risk.level,
        confidence=str(result.risk.confidence),
        reasons=reasons_of(result.findings, 0.0),
        evidence=evidence_of(result.findings, state, 0.0),
        policies_applied=policy_refs(outcome.applied),
        recommended_action=action_for(outcome.decision, outcome.applied),
        timestamp=now(),
        latency_ms=round(latency, 2),
        safe_output=result.safe_text,
        found=result.counts,
        segment_id=segment.id,
    )
    # Hashing the original would let someone confirm a guessed secret, so the redacted text is hashed instead.
    record_event(
        db,
        caller,
        state,
        request_id,
        EventData(
            "OUTPUT",
            outcome.decision,
            result.risk.score,
            result.risk.level,
            str(result.risk.confidence),
            out.reasons,
            out.evidence,
            out.policies_applied,
            [str(TrustLabel.MODEL_OUTPUT), *map(str, resolution.taint)],
            {"found": result.counts},
            agent=body.agent,
            content_hash=fingerprint(result.safe_text),
            content_length=len(body.output),
            latency_ms=latency,
        ),
    )
    db.commit()
    return out
