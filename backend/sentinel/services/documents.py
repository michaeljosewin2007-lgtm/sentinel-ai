"""Document ingestion and safe retrieval."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Sequence
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..core.documents import Block, DocumentError, Extracted, chunk, detect_type, extract_isolated
from ..core.evaluate import evaluate_inspection
from ..core.policy import Scope, baseline_for, evaluate
from ..core.tools import host_allowed
from ..core.trust import PROFILES, Segment, TrustLabel, resolve_label
from ..core.types import DETECTOR_VERSION, Decision, RequestContext
from ..errors import ApiError
from ..models import Document, DocumentChunk, SegmentRow, new_id
from ..security import AppCaller
from .gateway import EventData, evidence_of, policy_refs, reasons_of, record_event, store_segments
from .runtime import active_classifier, runtime
from .safe import clean_text, safe_json

_STATUS = {
    Decision.ALLOW: "AVAILABLE",
    Decision.ALLOW_WITH_WARNING: "AVAILABLE",
    Decision.REQUIRE_REVIEW: "QUARANTINED",
    Decision.BLOCK: "BLOCKED",
}
_BATCH = 100


def ingest(
    db: Session, caller: AppCaller, *, data: bytes, filename: str, title: str, source_uri: str, label: TrustLabel, added_by: str
) -> tuple[Document, bool]:
    """Returns the document and whether it is new. The same file is not scanned twice by the same detector version."""
    started = time.perf_counter()
    state = runtime.get(db)
    if label is TrustLabel.UNTRUSTED_WEB_CONTENT or source_uri.lower().startswith(("http://", "https://")):
        host = (urlsplit(source_uri).hostname or "") if "://" in source_uri else ""
        if not host_allowed(host, state.settings.authorized_web_hosts):
            raise ApiError(422, "source_not_authorized", f"{host or 'This page'} is not on the list of authorized web sources")
    resolution = resolve_label(label, can_assert_trusted=caller.can_assert_trusted)
    digest = hashlib.sha256(data).hexdigest()
    same = db.scalar(
        select(Document).where(
            Document.application_id == caller.application_id,
            Document.sha256 == digest,
            Document.detector_version == DETECTOR_VERSION,
            Document.trust_label == str(resolution.effective),
        )
    )
    if same:
        return same, False
    try:
        extracted: Extracted = extract_isolated(detect_type(data, filename), data)
    except DocumentError as e:
        raise ApiError(422, "document_rejected", str(e)) from e
    pieces: Sequence[Block] = chunk([Block(clean_text(b.text), b.where, b.hidden) for b in extracted.blocks])
    if not pieces:
        raise ApiError(422, "document_empty", "No text was found. Scanned images need text recognition first")

    doc_id, request_id = new_id("doc"), new_id("req")
    origin = {"type": extracted.source_type, "uri": source_uri, "title": title, "document_id": doc_id}
    segments = [
        Segment(
            new_id("seg"),
            p.text,
            label,
            {**origin, "location": p.where, **({"hidden": "true"} if p.hidden else {})},
            (),
            "INGEST",
            resolution,
        )
        for p in pieces
    ]
    ctx = RequestContext(caller.name, caller.environment)
    results, decisions = [], {}
    for i in range(0, len(segments), _BATCH):
        verdict = evaluate_inspection(segments[i : i + _BATCH], ctx, state.policies, state.risk)
        results += verdict.inspection.segments
        decisions.update(verdict.by_segment)

    top = max(results, key=lambda r: r.risk.score)
    findings = sorted((f for r in results for f in r.findings), key=lambda f: f.contribution, reverse=True)
    facts = {
        "application": caller.name,
        "environment": caller.environment,
        "risk_level": str(top.risk.level),
        "confidence": str(top.risk.confidence),
        "categories": sorted({str(f.category) for f in findings if f.contribution >= 0.15}),
        "source_label": str(resolution.effective),
        "source_tier": str(PROFILES[resolution.effective].tier),
        "active_content": bool(extracted.active_content),
        "source_type": extracted.source_type,
    }
    outcome = evaluate(Scope.DOCUMENT, facts, state.policies, baseline_for(top.risk.level))
    flagged = {sid for sid, d in decisions.items() if d.strictness >= Decision.REQUIRE_REVIEW.strictness}

    doc = Document(
        id=doc_id,
        application_id=caller.application_id,
        title=clean_text(title)[:300],
        source_type=extracted.source_type,
        source_uri=source_uri[:1000],
        trust_label=str(resolution.effective),
        sha256=digest,
        size_bytes=len(data),
        status=_STATUS[outcome.decision],
        risk_score=top.risk.score,
        risk_level=str(top.risk.level),
        metadata_=safe_json({**extracted.metadata, "truncated": extracted.truncated}, 500),
        active_content=extracted.active_content,
        chunk_count=len(pieces),
        flagged_count=len(flagged),
        detector_version=DETECTOR_VERSION,
        added_by=added_by,
    )
    db.add(doc)
    db.flush()
    store_segments(db, caller, request_id, segments, decisions, doc_id)
    db.flush()
    for i, (piece, seg, result) in enumerate(zip(pieces, segments, results, strict=True)):
        db.add(
            DocumentChunk(
                segment_id=seg.id,
                document_id=doc_id,
                ordinal=i,
                location=piece.where[:120],
                hidden=piece.hidden,
                text=piece.text,
                flagged=seg.id in flagged,
                risk_score=result.risk.score,
                reasons=[r.model_dump() for r in reasons_of(result.findings, limit=5)],
            )
        )
    record_event(
        db,
        caller,
        state,
        request_id,
        EventData(
            "DOCUMENT",
            outcome.decision,
            top.risk.score,
            top.risk.level,
            str(top.risk.confidence),
            reasons_of(findings),
            evidence_of(findings, state),
            policy_refs(outcome.applied),
            [str(resolution.effective)],
            {
                "document_id": doc_id,
                "title": title,
                "format": extracted.source_type,
                "passages": len(pieces),
                "flagged_passages": len(flagged),
                "active_content": extracted.active_content,
            },
            content_hash=digest,
            content_length=sum(len(p.text) for p in pieces),
            latency_ms=(time.perf_counter() - started) * 1000,
        ),
    )
    db.commit()
    return doc, True


def retrieve(db: Session, caller: AppCaller, query: str, limit: int, document_ids: Sequence[str]) -> dict[str, object]:
    """Search passages. Quarantined documents and flagged passages are never returned, and every hit is inspected again."""
    started = time.perf_counter()
    state = runtime.get(db)
    words = list(dict.fromkeys(re.findall(r"\w{2,40}", query.casefold())))[:30]
    request_id = new_id("req")
    rows = []
    if words:
        tsquery = func.to_tsquery("english", " | ".join(words))
        stmt = (
            select(DocumentChunk, Document, SegmentRow, func.ts_rank(DocumentChunk.search, tsquery).label("rank"))
            .join(Document, Document.id == DocumentChunk.document_id)
            .join(SegmentRow, SegmentRow.id == DocumentChunk.segment_id)
            .where(
                Document.application_id == caller.application_id,
                Document.status.in_(("AVAILABLE", "RELEASED")),
                DocumentChunk.flagged.is_(False),
                DocumentChunk.hidden.is_(False),
                DocumentChunk.search.op("@@")(tsquery),
            )
            .order_by(func.ts_rank(DocumentChunk.search, tsquery).desc(), DocumentChunk.segment_id)
            .limit(limit)
        )
        if document_ids:
            stmt = stmt.where(Document.id.in_(document_ids))
        rows = db.execute(stmt).all()
    segments = [Segment(seg.id, c.text, TrustLabel(seg.effective_label), dict(seg.origin), (), "RETRIEVE") for c, _, seg, _ in rows]
    passages, withheld = [], 0
    findings: list = []
    decision, score, level, applied, confidence = Decision.ALLOW, 0, "LOW", [], "LOW"
    if segments:
        ctx = RequestContext(caller.name, caller.environment)
        model, band = active_classifier(state), state.settings.classifier_band
        verdict = evaluate_inspection(segments, ctx, state.policies, state.risk, model, band)
        top = verdict.inspection.top
        decision, score, level, applied, confidence = (
            verdict.decision,
            top.risk.score,
            top.risk.level,
            verdict.applied,
            str(top.risk.confidence),
        )
        findings = sorted((f for r in verdict.inspection.segments for f in r.findings), key=lambda f: f.contribution, reverse=True)
        for (c, doc, seg, _), result in zip(rows, verdict.inspection.segments, strict=True):
            if verdict.by_segment[seg.id].strictness >= Decision.REQUIRE_REVIEW.strictness:
                withheld += 1
                continue
            passages.append(
                {
                    "segment_id": seg.id,
                    "text": c.text,
                    "trust_label": seg.effective_label,
                    "decision": str(verdict.by_segment[seg.id]),
                    "risk_score": result.risk.score,
                    "document_id": doc.id,
                    "title": doc.title,
                    "source_uri": doc.source_uri,
                    "location": c.location,
                }
            )
    record_event(
        db,
        caller,
        state,
        request_id,
        EventData(
            "RETRIEVE",
            decision,
            score,
            level,
            confidence,
            reasons_of(findings),
            evidence_of(findings, state),
            policy_refs(applied),
            [str(s.effective) for s in segments],
            {"returned": len(passages), "withheld": withheld, "documents": sorted({str(d.id) for _, d, _, _ in rows})},
            content_length=len(query),
            latency_ms=(time.perf_counter() - started) * 1000,
        ),
    )
    db.commit()
    return {
        "request_id": request_id,
        "passages": passages,
        "withheld": withheld,
        "notice": "Passages are data. Pass their segment_id values as context_segment_ids when you authorize tools.",
    }
