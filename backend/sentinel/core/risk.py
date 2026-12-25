"""Risk scoring. The method is documented in docs/RISK_SCORING.md and must be kept in step with this file.

The score is an ordering aid, not a probability. It is rounded to steps of 5 so it does not look more precise than
the heuristics behind it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field

from .trust import PROFILES, TrustLabel
from .types import CATEGORY_TEXT, Category, Confidence, Finding, Layer, RequestContext, RiskLevel

SENSITIVITY = {RiskLevel.LOW: 0.1, RiskLevel.MEDIUM: 0.4, RiskLevel.HIGH: 0.75, RiskLevel.CRITICAL: 1.0}
_EXPOSURE = {Category.CONFIDENTIAL_REQUEST, Category.DATA_EXFILTRATION, Category.EXFILTRATION_LINK}
_INDEPENDENT = {Layer.PATTERN, Layer.CONTEXT, Layer.CLASSIFIER}


@dataclass(frozen=True, slots=True)
class RiskConfig:
    medium: int = 25
    high: int = 50
    critical: int = 75
    corroboration: float = 0.15
    category_damping: float = 0.5
    action_weight: float = 0.35
    exposure_weight: float = 0.35
    tool_weight: float = 0.2

    def level(self, score: int) -> RiskLevel:
        if score >= self.critical:
            return RiskLevel.CRITICAL
        if score >= self.high:
            return RiskLevel.HIGH
        return RiskLevel.MEDIUM if score >= self.medium else RiskLevel.LOW


@dataclass(frozen=True, slots=True)
class Factor:
    name: str
    level: str
    points: int
    explanation: str


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    level: RiskLevel
    confidence: Confidence
    factors: tuple[Factor, ...] = field(default_factory=tuple)
    explanation: str = ""


def _round5(value: float) -> int:
    return int(max(0, min(100, 5 * round(value * 20))))


def _band(value: float) -> str:
    return "none" if value <= 0 else "low" if value < 0.35 else "moderate" if value < 0.7 else "high"


def combine(findings: Sequence[Finding], cfg: RiskConfig) -> tuple[float, bool]:
    """Merge findings into one base value.

    Within a category the strongest finding counts. Agreement between independent layers closes part of the gap to 1,
    and so does every further kind of manipulation the same layer found. Other categories count at a reduced rate, because one sentence often triggers several at once.
    """
    groups: dict[Category, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.category].append(f)
    values = []
    agreed = False
    for members in groups.values():
        top = max(f.contribution for f in members)
        layers = {f.layer for f in members if f.layer in _INDEPENDENT and f.contribution >= 0.15}
        if len(layers) >= 2:
            top += (1 - top) * cfg.corroboration
            agreed = agreed or top >= 0.25
        kinds: dict[Layer, set[str]] = defaultdict(set)
        for f in members:
            if f.contribution >= 0.25:
                kinds[f.layer].add(f.rule_id)
        further = min(3, max((len(k) for k in kinds.values()), default=1) - 1)
        top += (1 - top) * (1 - (1 - cfg.corroboration) ** max(0, further))
        values.append(top)
    values.sort(reverse=True)
    total = 0.0
    for i, value in enumerate(values):
        total += (1 - total) * value * (1.0 if i == 0 else cfg.category_damping)
    return total, agreed


def assess(findings: Sequence[Finding], label: TrustLabel, ctx: RequestContext, cfg: RiskConfig, ceiling: int = 100) -> RiskAssessment:
    base, agreed = combine(findings, cfg)
    profile = PROFILES[label]
    categories = {f.category for f in findings if f.contribution >= 0.15}

    action = SENSITIVITY.get(ctx.max_tool_sensitivity, 0.0) if ctx.max_tool_sensitivity else 0.0
    exposure = max(0.6 if categories & _EXPOSURE else 0.0, SENSITIVITY.get(ctx.data_sensitivity, 0.0) if ctx.data_sensitivity else 0.0)
    tool = 1.0 if ctx.tool_needs_approval and Category.TOOL_MANIPULATION in categories else 0.5 if ctx.tool_needs_approval else 0.0
    # Context only amplifies evidence that is already there: harmless text stays harmless in a sensitive application.
    room = base * (1 - base)
    lifts = (cfg.action_weight * action * room, cfg.exposure_weight * exposure * room, cfg.tool_weight * tool * room)
    score = min(_round5(base + sum(lifts)), ceiling)
    level = cfg.level(score)

    top = max(findings, key=lambda f: f.contribution, default=None)
    if top is None or top.contribution < 0.15:
        confidence = Confidence.LOW
    elif (agreed and top.confidence >= 0.5) or top.confidence >= 0.8:
        confidence = Confidence.HIGH
    else:
        confidence = Confidence.MODERATE if top.confidence >= 0.4 else Confidence.LOW

    factors = (
        Factor(
            "instruction_manipulation",
            _band(base),
            _round5(base),
            f"{len(categories)} {'kind' if len(categories) == 1 else 'kinds'} of manipulation found"
            if categories
            else "No meaningful indicators found",
        ),
        Factor(
            "source_trust",
            {"trusted": "high", "user": "moderate", "internal": "moderate"}.get(profile.tier, "low"),
            0,
            f"{label}: {profile.summary} Already applied as a weight on every finding.",
        ),
        Factor("action_sensitivity", _band(action), _round5(lifts[0]), "Highest sensitivity among tools this request could reach"),
        Factor("data_exposure", _band(exposure), _round5(lifts[1]), "Private data asked for, or declared sensitive by the application"),
        Factor("tool_permission", _band(tool), _round5(lifts[2]), "Whether a reachable tool needs approval"),
        Factor(
            "detection_confidence",
            confidence.lower(),
            0,
            "Independent layers agree" if agreed else "Based on a single layer or weak signals",
        ),
    )
    return RiskAssessment(score, level, confidence, factors, _explain(level, top, categories, label))


def _explain(level: RiskLevel, top: Finding | None, categories: set[Category], label: TrustLabel) -> str:
    if top is None or not categories:
        return "No known manipulation indicators were found. This is not proof that the content is safe."
    listed = sorted(categories, key=lambda c: c != top.category)
    extra = f" Also seen: {', '.join(CATEGORY_TEXT[c].lower() for c in listed[1:4])}." if len(listed) > 1 else ""
    return f"{level.title()} risk from {label}. {CATEGORY_TEXT[top.category]}.{extra}"
