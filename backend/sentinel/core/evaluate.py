"""Joins detection and policy into one decision. The gateway, the console and the lab all go through these functions."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from .detection import Inspection, inspect_segments
from .detection.classifier import Classifier
from .output import OutputInspection
from .policy import Applied, Outcome, Policy, Scope, baseline_for, evaluate
from .risk import RiskConfig
from .trust import Segment
from .types import Decision, RequestContext, strictest


@dataclass(slots=True)
class InspectionVerdict:
    decision: Decision
    inspection: Inspection
    applied: list[Applied]
    by_segment: dict[str, Decision] = field(default_factory=dict)


def evaluate_inspection(
    segments: Sequence[Segment],
    ctx: RequestContext,
    policies: Sequence[Policy],
    cfg: RiskConfig,
    classifier: Classifier | None = None,
    ambiguous: tuple[int, int] = (20, 70),
) -> InspectionVerdict:
    """Policies look at one segment at a time, so a rule about web content never fires on the user's own words."""
    inspection = inspect_segments(segments, ctx, cfg, classifier, ambiguous)
    applied: dict[str, Applied] = {}
    decisions: dict[str, Decision] = {}
    for result in inspection.segments:
        seg = result.segment
        facts = {
            "application": ctx.application,
            "environment": ctx.environment,
            "risk_level": str(result.risk.level),
            "confidence": str(result.risk.confidence),
            "categories": sorted({str(f.category) for f in result.findings if f.contribution >= 0.15}),
            "source_label": str(seg.effective),
            "declared_label": str(seg.label),
            "source_tier": str(seg.tier),
            "trust_elevation": bool(seg.resolution and seg.resolution.elevation_attempted),
        }
        outcome = evaluate(Scope.INSPECT, facts, policies, baseline_for(result.risk.level))
        decisions[seg.id] = outcome.decision
        for item in outcome.applied:
            applied.setdefault(item.id, item)
    ordered = sorted(applied.values(), key=lambda a: a.effect.strictness, reverse=True)
    return InspectionVerdict(strictest(*decisions.values()), inspection, ordered, decisions)


def evaluate_output(result: OutputInspection, policies: Sequence[Policy], *, application: str, environment: str) -> Outcome:
    facts = {
        "application": application,
        "environment": environment,
        "risk_level": str(result.risk.level),
        "confidence": str(result.risk.confidence),
        "categories": sorted({str(f.category) for f in result.findings}),
        "leak_kinds": sorted(result.counts),
    }
    return evaluate(Scope.OUTPUT, facts, policies, baseline_for(result.risk.level))
