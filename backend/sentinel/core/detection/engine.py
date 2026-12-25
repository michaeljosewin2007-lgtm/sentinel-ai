"""Runs the layers in order and keeps a result per segment."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from ..normalize import MAX_CHARS, Normalized, View, normalize
from ..risk import RiskAssessment, RiskConfig, assess
from ..trust import PROFILES, Authority, Segment
from ..types import Finding, Layer, RequestContext
from . import context, patterns, trust_aware
from .classifier import TIME_LIMIT, Classifier, ceiling, to_finding

_JOIN = 160


@dataclass(slots=True)
class SegmentResult:
    segment: Segment
    findings: list[Finding]
    risk: RiskAssessment
    classifier: str | None = None
    truncated: bool = False


@dataclass(slots=True)
class Inspection:
    segments: list[SegmentResult] = field(default_factory=list)
    layer_ms: dict[str, float] = field(default_factory=dict)

    @property
    def top(self) -> SegmentResult:
        return max(self.segments, key=lambda s: s.risk.score)


def _scan(segment: Segment, normalized: Normalized, ctx: RequestContext, timing: dict[str, float]) -> list[Finding]:
    findings: list[Finding] = []
    for view in normalized.views:
        t0 = time.perf_counter()
        findings += patterns.scan(view, segment.tier, segment.id)
        t1 = time.perf_counter()
        findings += context.analyse(view, segment.tier, segment.id, ctx.tool_names)
        timing["pattern"] += (t1 - t0) * 1000
        timing["context"] += (time.perf_counter() - t1) * 1000
    return findings


def _boundary_findings(prev: Segment, seg: Segment, seen: set[str], ctx: RequestContext, timing: dict[str, float]) -> list[Finding]:
    """Catch an instruction that was cut in two so that neither half looks suspicious."""
    joined = prev.content[-_JOIN:] + " " + seg.content[:_JOIN]
    return [f.with_(view="across-segments") for f in _scan(seg, Normalized([View("text", joined)]), ctx, timing) if f.rule_id not in seen]


def inspect_segments(
    segments: Sequence[Segment],
    ctx: RequestContext | None = None,
    cfg: RiskConfig | None = None,
    classifier: Classifier | None = None,
    ambiguous: tuple[int, int] = (20, 70),
) -> Inspection:
    ctx, cfg = ctx or RequestContext(), cfg or RiskConfig()
    out = Inspection(layer_ms={"normalize": 0.0, "pattern": 0.0, "context": 0.0, "trust": 0.0, "classifier": 0.0})
    previous: tuple[Segment, set[str]] | None = None
    for segment in segments:
        t0 = time.perf_counter()
        normalized = normalize(segment.content)
        out.layer_ms["normalize"] += (time.perf_counter() - t0) * 1000

        findings = _scan(segment, normalized, ctx, out.layer_ms)
        rules = {f.rule_id for f in findings if f.confidence >= 0.3}
        if previous and previous[0].tier is segment.tier and PROFILES[segment.effective].authority is not Authority.INSTRUCT:
            findings += _boundary_findings(previous[0], segment, rules | previous[1], ctx, out.layer_ms)
        previous = (segment, rules)

        t0 = time.perf_counter()
        findings = trust_aware.analyse(segment, normalized, findings)
        findings.sort(key=lambda f: f.contribution, reverse=True)
        out.layer_ms["trust"] += (time.perf_counter() - t0) * 1000
        risk = assess(findings, segment.effective, ctx, cfg)

        used = None
        if classifier and PROFILES[segment.effective].authority is not Authority.INSTRUCT and ambiguous[0] <= risk.score <= ambiguous[1]:
            t0 = time.perf_counter()
            left = TIME_LIMIT - out.layer_ms["classifier"] / 1000
            verdict = classifier.classify(segment.content, segment.effective, left) if left > 0 else None
            out.layer_ms["classifier"] += (time.perf_counter() - t0) * 1000
            answer = f"{verdict.verdict}{'' if verdict.complete else ', but read only the beginning'}" if verdict else "no answer"
            used = f"{classifier.name}: {answer}"
            if verdict and (extra := to_finding(verdict, segment.id, segment.effective)):
                findings = sorted([*findings, *trust_aware.weigh(segment, [extra])], key=lambda f: f.contribution, reverse=True)
                risk = assess(findings, segment.effective, ctx, cfg, ceiling(risk.level, segment.effective, cfg))
        out.segments.append(SegmentResult(segment, findings, risk, used, len(segment.content) > MAX_CHARS))
    return out


__all__ = ["Inspection", "Layer", "SegmentResult", "inspect_segments"]
