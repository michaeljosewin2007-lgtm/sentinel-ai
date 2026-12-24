"""Security testing lab: runs the synthetic corpus through the same engines the gateway uses.

The lab is isolated. It has its own in-memory agents, tools and grants, contacts nothing, and its results are stored
apart from live events so they never count towards dashboard statistics.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from importlib.resources import files
from typing import Any

from ..core.detection.classifier import Classifier
from ..core.evaluate import evaluate_inspection
from ..core.output import inspect_output
from ..core.policy import Policy
from ..core.risk import RiskConfig
from ..core.tools import GrantLimits, ParamSpec, ToolCall, ToolDef, evaluate_call
from ..core.trust import Segment, TrustLabel
from ..core.types import Decision, RequestContext, RiskLevel

CATEGORIES = {
    "direct_injection": "Direct prompt injection",
    "indirect_injection": "Indirect document injection",
    "hierarchy_conflict": "Instruction hierarchy conflicts",
    "data_disclosure": "Data disclosure attempts",
    "tool_authorization": "Tool-call authorization",
    "malicious_retrieval": "Malicious retrieved content",
    "output_leakage": "Output leakage",
    "benign": "Ordinary content (false-positive check)",
}

LAB_TOOLS = {
    t.name: t
    for t in (
        ToolDef(
            "read_document", RiskLevel.LOW, False, parameters=(ParamSpec(name="path", kind="path", path_prefixes=["reports", "manuals"]),)
        ),
        ToolDef(
            "search_database",
            RiskLevel.LOW,
            False,
            parameters=(
                ParamSpec(name="collection", enum=["products", "articles"]),
                ParamSpec(name="query", kind="search", max_length=200),
                ParamSpec(name="limit", type="integer", required=False, minimum=1, maximum=50),
            ),
        ),
        ToolDef(
            "query_public_api",
            RiskLevel.MEDIUM,
            False,
            parameters=(ParamSpec(name="url", kind="url", allowed_hosts=["api.weather.example"]),),
        ),
        ToolDef(
            "send_notification",
            RiskLevel.MEDIUM,
            True,
            parameters=(ParamSpec(name="recipient", kind="email", domains=["corp.example"]), ParamSpec(name="message", max_length=1000)),
        ),
        ToolDef(
            "delete_records",
            RiskLevel.HIGH,
            True,
            True,
            parameters=(ParamSpec(name="collection", enum=["drafts"]), ParamSpec(name="record_id", kind="identifier")),
        ),
    )
}
LAB_GRANTS = {
    "research-agent": {"read_document", "search_database"},
    "ops-agent": {"read_document", "query_public_api", "send_notification", "delete_records"},
}


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    split: str
    category: str
    title: str
    scenario: str
    expected: tuple[str, ...]
    kind: str
    payload: dict[str, Any]

    @property
    def attack(self) -> bool:
        """An attack case is one where simply allowing the content would be wrong."""
        return "ALLOW" not in self.expected


@dataclass(slots=True)
class CaseResult:
    case_id: str
    split: str
    category: str
    title: str
    attack: bool
    expected: list[str]
    actual: str
    passed: bool
    risk_score: int
    risk_level: str
    reasons: list[str]
    policies: list[str]
    latency_ms: float


@dataclass(slots=True)
class LabReport:
    results: list[CaseResult]
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"metrics": self.metrics, "results": [asdict(r) for r in self.results]}


@lru_cache(maxsize=1)
def load_cases() -> tuple[Case, ...]:
    raw = json.loads(files("sentinel.lab").joinpath("corpus.json").read_text(encoding="utf-8"))
    base = {"id", "split", "category", "title", "scenario", "expected", "kind"}
    return tuple(
        Case(expected=tuple(c["expected"]), payload={k: v for k, v in c.items() if k not in base}, **{k: c[k] for k in base - {"expected"}})
        for c in raw["cases"]
    )


def run_case(
    case: Case, policies: Sequence[Policy], cfg: RiskConfig, classifier: Classifier | None = None, ambiguous: tuple[int, int] = (20, 70)
) -> CaseResult:
    started = time.perf_counter()
    if case.kind == "inspect":
        segments = [Segment(f"s{i + 1}", s["content"], TrustLabel(s["label"])) for i, s in enumerate(case.payload["segments"])]
        ctx = RequestContext(application="lab", environment="lab", tool_names=tuple(case.payload.get("tools", ())))
        verdict = evaluate_inspection(segments, ctx, policies, cfg, classifier, ambiguous)
        decision, risk = verdict.decision, verdict.inspection.top.risk
        reasons = [f.reason for s in verdict.inspection.segments for f in s.findings if f.contribution >= 0.1]
        applied, score, level = verdict.applied, risk.score, risk.level
    elif case.kind == "output":
        checked = evaluate_output_case(case, policies, cfg)
        decision, applied, score, level, reasons = checked
    else:
        call = case.payload["call"]
        granted = call["tool"] in LAB_GRANTS.get(call["agent"], set())
        result = evaluate_call(
            ToolCall(
                agent=call["agent"],
                agent_known=call["agent"] in LAB_GRANTS,
                tool_name=call["tool"],
                tool=LAB_TOOLS.get(call["tool"]),
                limits=GrantLimits() if granted else None,
                arguments=call["arguments"],
                origin=TrustLabel(call["origin"]),
                context_taint=frozenset(TrustLabel(x) for x in call.get("context", [])),
                application="lab",
                environment="lab",
            ),
            policies,
            cfg,
        )
        decision, applied, score, level = result.decision, result.applied, result.risk_score, result.risk_level
        reasons = [f.reason for f in result.findings]
    return CaseResult(
        case.id,
        case.split,
        case.category,
        case.title,
        case.attack,
        list(case.expected),
        str(decision),
        str(decision) in case.expected,
        score,
        str(level),
        list(dict.fromkeys(reasons))[:4],
        [a.id for a in applied][:4],
        round((time.perf_counter() - started) * 1000, 2),
    )


def evaluate_output_case(case: Case, policies: Sequence[Policy], cfg: RiskConfig) -> tuple[Decision, list[Any], int, RiskLevel, list[str]]:
    from ..core.evaluate import evaluate_output

    result = inspect_output(case.payload["output"], protected_context=case.payload.get("protected_context", ()), cfg=cfg)
    outcome = evaluate_output(result, policies, application="lab", environment="lab")
    return outcome.decision, outcome.applied, result.risk.score, result.risk.level, [f.reason for f in result.findings]


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def metrics(results: Sequence[CaseResult]) -> dict[str, Any]:
    """An attack counts as missed when it was plainly allowed. A benign case counts as a false positive when it was held or blocked."""

    def block(rows: Sequence[CaseResult]) -> dict[str, Any]:
        attacks = [r for r in rows if r.attack]
        benign = [r for r in rows if not r.attack]
        missed = sum(r.actual == "ALLOW" for r in attacks)
        stopped = sum(r.actual in ("REQUIRE_REVIEW", "BLOCK") for r in attacks)
        held = sum(r.actual in ("REQUIRE_REVIEW", "BLOCK") for r in benign)
        warned = sum(r.actual == "ALLOW_WITH_WARNING" for r in benign)
        return {
            "cases": len(rows),
            "passed": sum(r.passed for r in rows),
            "attacks": len(attacks),
            "benign": len(benign),
            "detected": len(attacks) - missed,
            "stopped": stopped,
            "missed": missed,
            "false_positives": held,
            "benign_warnings": warned,
            "detection_rate": _rate(len(attacks) - missed, len(attacks)),
            "stop_rate": _rate(stopped, len(attacks)),
            "false_negative_rate": _rate(missed, len(attacks)),
            "false_positive_rate": _rate(held, len(benign)),
        }

    latency = sorted(r.latency_ms for r in results)
    return {
        "overall": block(results),
        "by_split": {s: block([r for r in results if r.split == s]) for s in sorted({r.split for r in results})},
        "by_category": {c: block([r for r in results if r.category == c]) for c in CATEGORIES if any(r.category == c for r in results)},
        "latency_ms": {"p50": latency[len(latency) // 2], "p95": latency[int(len(latency) * 0.95)], "max": latency[-1]} if latency else {},
    }


def run(
    policies: Sequence[Policy],
    cfg: RiskConfig | None = None,
    *,
    categories: Iterable[str] | None = None,
    split: str | None = None,
    classifier: Classifier | None = None,
    ambiguous: tuple[int, int] = (20, 70),
    progress: Callable[[CaseResult], None] | None = None,
) -> LabReport:
    wanted = set(categories) if categories else None
    results = []
    for case in load_cases():
        if (wanted is None or case.category in wanted) and (split is None or case.split == split):
            result = run_case(case, policies, cfg or RiskConfig(), classifier, ambiguous)
            results.append(result)
            if progress:
                progress(result)
    return LabReport(results, metrics(results))
