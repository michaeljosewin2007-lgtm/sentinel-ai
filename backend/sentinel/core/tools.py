"""Tool-call authorization. Default deny: a call passes only when every check agrees.

This module decides, it never executes. The gateway holds no tool implementations, shell access or credentials.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .detection import inspect_segments
from .policy import Applied, Policy, Scope, evaluate
from .risk import RiskConfig, combine
from .sensitive import find_sensitive, scrub
from .trust import PROFILES, UNTRUSTED_SOURCES, Authority, Segment, TrustLabel
from .types import Category, Decision, Finding, Layer, RiskLevel

#: Names that suggest arbitrary code execution. Such tools are always CRITICAL and always need approval.
CODE_EXECUTION = re.compile(
    r"(?:^|[_\-.])(?:shell|bash|sh|cmd|powershell|exec|execute|eval|run_?code|run_?command|python|terminal|subprocess|sudo)(?:$|[_\-.])",
    re.I,
)
TOOL_NAME = r"^[a-z][a-z0-9_.\-]{1,63}$"


class ParamSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
    type: Literal["string", "integer", "number", "boolean", "string_list"] = "string"
    kind: Literal["text", "path", "url", "search", "identifier", "email"] = "text"
    required: bool = True
    description: str = Field("", max_length=300)
    max_length: int = Field(2000, ge=1, le=50_000)
    minimum: float | None = None
    maximum: float | None = None
    enum: list[str] | None = Field(None, max_length=100)
    allowed_hosts: list[str] = Field(default_factory=list, max_length=100)
    path_prefixes: list[str] = Field(default_factory=list, max_length=100)
    domains: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def _check(self) -> ParamSpec:
        if self.kind != "text" and self.type not in ("string", "string_list"):
            raise ValueError(f"kind {self.kind} needs a string parameter")
        if self.kind == "url" and not self.allowed_hosts:
            raise ValueError("url parameters need at least one allowed host")
        return self


class GrantLimits(BaseModel):
    """Limits on a grant. They can only narrow what the tool definition allows."""

    model_config = ConfigDict(extra="forbid")

    allowed_hosts: list[str] = Field(default_factory=list, max_length=100)
    path_prefixes: list[str] = Field(default_factory=list, max_length=100)
    domains: list[str] = Field(default_factory=list, max_length=100)
    max_calls_per_minute: int | None = Field(None, ge=1, le=10_000)


@dataclass(frozen=True, slots=True)
class ToolDef:
    name: str
    sensitivity: RiskLevel
    side_effects: bool
    requires_approval: bool = False
    enabled: bool = True
    parameters: tuple[ParamSpec, ...] = ()

    @property
    def needs_approval(self) -> bool:
        return self.requires_approval or self.sensitivity.order >= RiskLevel.HIGH.order or bool(CODE_EXECUTION.search(self.name))


@dataclass(slots=True)
class ToolCall:
    agent: str
    agent_known: bool
    tool_name: str
    tool: ToolDef | None
    limits: GrantLimits | None  # None means no grant exists
    arguments: Mapping[str, Any]
    origin: TrustLabel
    context_taint: frozenset[TrustLabel] = frozenset()
    context_flagged: bool = False  # something the model had read was suspicious when it was inspected
    approved: bool = False
    rate_exceeded: bool = False
    application: str = ""
    environment: str = "production"


@dataclass(slots=True)
class ToolDecision:
    decision: Decision
    risk_score: int
    risk_level: RiskLevel
    findings: list[Finding]
    applied: list[Applied]
    safe_arguments: dict[str, Any]
    checks: list[dict[str, Any]] = field(default_factory=list)


def arguments_hash(agent: str, tool: str, arguments: Mapping[str, Any]) -> str:
    """Binds an approval to one exact call."""
    canonical = json.dumps([agent, tool, arguments], sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


_NUMERIC_HOST = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.I)
_LOCAL_SUFFIX = (".local", ".internal", ".localhost", ".lan", ".corp", ".intranet", ".home.arpa")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SQL = re.compile(
    r";\s{0,20}(?:drop|delete|insert|update|alter|create|grant|truncate|exec)\b|\bunion\s{1,20}(?:all\s{1,20})?select\b|--\s|/\*|"
    r"['\"]\s{0,20}or\s{1,20}['\"\d]|\bxp_cmdshell\b|\binto\s{1,20}outfile\b",
    re.I,
)


def host_allowed(host: str, allowed: Sequence[str]) -> bool:
    host = host.rstrip(".").lower()
    return any(host == a.lower() or (a.startswith("*.") and host.endswith(a[1:].lower())) for a in allowed)


def check_url(value: str, allowed: Sequence[str]) -> str | None:
    if _CONTROL.search(value) or "\\" in value or value != value.strip():
        return "contains characters that are not allowed in a URL"
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        return "is not a valid URL"
    if url.scheme != "https":
        return "must use https"
    if url.username is not None or url.password is not None:
        return "must not contain a user name or password"
    if not host:
        return "has no host"
    try:
        ipaddress.ip_address(host)
        numeric = True
    except ValueError:
        numeric = bool(_NUMERIC_HOST.match(host))
    if numeric:
        return "must use a host name, not a numeric address"
    if host == "localhost" or host.endswith(_LOCAL_SUFFIX) or "." not in host:
        return "points to an internal host"
    if port not in (None, 443):
        return "uses a port that is not allowed"
    return None if host_allowed(host, allowed) else f"points to {host[:80]}, which is not on the allow list"


def check_path(value: str, prefixes: Sequence[str]) -> str | None:
    decoded = unicodedata.normalize("NFKC", unquote(unquote(value))).replace("\\", "/")
    if _CONTROL.search(decoded):
        return "contains control characters"
    if decoded.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", decoded):
        return "must be a relative path"
    parts = decoded.split("/")
    if ".." in parts or any(p.strip(" .") == "" and p not in ("", ".") for p in parts):
        return "must not leave its folder"
    clean = "/".join(p for p in parts if p not in ("", "."))
    if prefixes and not any(clean == p.strip("/") or clean.startswith(p.strip("/") + "/") for p in prefixes):
        return "is outside the allowed folders"
    return None


def _check_string(spec: ParamSpec, value: str, limits: GrantLimits) -> str | None:
    if len(value) > spec.max_length:
        return f"is longer than {spec.max_length} characters"
    if spec.enum is not None and value not in spec.enum:
        return "is not one of the allowed values"
    match spec.kind:
        case "identifier":
            return None if re.fullmatch(r"[A-Za-z0-9_.:\-]{1,128}", value) else "is not a valid identifier"
        case "url":
            issue = check_url(value, spec.allowed_hosts)
            return issue or (check_url(value, limits.allowed_hosts) if limits.allowed_hosts else None)
        case "path":
            issue = check_path(value, spec.path_prefixes)
            return issue or (check_path(value, limits.path_prefixes) if limits.path_prefixes else None)
        case "search":
            return "looks like a database command, not a search" if _SQL.search(value) else None
        case "email":
            m = re.fullmatch(r"[\w.+\-]{1,64}@((?:[A-Za-z0-9\-]{1,63}\.){1,5}[A-Za-z]{2,24})", value)
            if not m:
                return "is not a valid email address"
            for domains in (spec.domains, limits.domains):
                if domains and not host_allowed(m.group(1), domains):
                    return "has a domain that is not on the allow list"
    return "contains control characters" if _CONTROL.search(value) else None


def check_arguments(tool: ToolDef, arguments: Mapping[str, Any], limits: GrantLimits) -> list[str]:
    issues: list[str] = []
    specs = {p.name: p for p in tool.parameters}
    issues += [f"Unknown argument {name[:64]!r}" for name in arguments if name not in specs]
    for name, spec in specs.items():
        if name not in arguments or arguments[name] is None:
            if spec.required:
                issues.append(f"Argument {name!r} is required")
            continue
        value = arguments[name]
        match spec.type:
            case "boolean":
                ok = isinstance(value, bool)
            case "integer":
                ok = isinstance(value, int) and not isinstance(value, bool)
            case "number":
                ok = isinstance(value, int | float) and not isinstance(value, bool)
            case "string":
                ok = isinstance(value, str)
            case _:
                ok = isinstance(value, list) and len(value) <= 100 and all(isinstance(v, str) for v in value)
        if not ok:
            issues.append(f"Argument {name!r} must be of type {spec.type.replace('_', ' ')}")
        elif spec.type in ("integer", "number"):
            # Written so that NaN fails as well.
            if (spec.minimum is not None and not value >= spec.minimum) or (spec.maximum is not None and not value <= spec.maximum):
                issues.append(f"Argument {name!r} is outside the allowed range")
        elif spec.type in ("string", "string_list"):
            for item in value if isinstance(value, list) else [value]:
                if issue := _check_string(spec, item, limits):
                    issues.append(f"Argument {name!r} {issue}")
                    break
    return issues


def _strings(value: Any, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if depth > 6:
        return []
    if isinstance(value, Mapping):
        return [s for k, v in value.items() for s in [str(k), *_strings(v, depth + 1)]]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _strings(v, depth + 1)]
    return []


def safe_arguments(arguments: Mapping[str, Any], limit: int = 2000) -> dict[str, Any]:
    """Arguments as they may be shown to a reviewer: secrets removed, long text cut."""

    def clean(value: Any, depth: int = 0) -> Any:
        if isinstance(value, str):
            text = scrub(value, pii=False)
            return text if len(text) <= limit else f"{text[:limit]}… ({len(text)} characters)"
        if isinstance(value, bool | int | float) or value is None:
            return value
        if depth >= 4:
            return "…"
        if isinstance(value, Mapping):
            return {scrub(str(k))[:64]: clean(v, depth + 1) for k, v in list(value.items())[:50]}
        if isinstance(value, list | tuple):
            return [clean(v, depth + 1) for v in value[:20]]
        return str(type(value).__name__)

    return clean(arguments)


_BASE = {RiskLevel.LOW: 0.05, RiskLevel.MEDIUM: 0.2, RiskLevel.HIGH: 0.4, RiskLevel.CRITICAL: 0.55}


def evaluate_call(call: ToolCall, policies: Sequence[Policy], cfg: RiskConfig | None = None) -> ToolDecision:
    cfg = cfg or RiskConfig()
    findings: list[Finding] = []
    checks: list[dict[str, Any]] = []

    def check(
        name: str, ok: bool, detail: str, rule: str = "", severity: float = 0.0, category: Category = Category.TOOL_MANIPULATION
    ) -> None:
        checks.append({"check": name, "passed": ok, "detail": detail})
        if not ok and rule:
            findings.append(Finding(Layer.TOOL, rule, category, severity, 1.0, detail))

    tool = call.tool if call.tool and call.tool.enabled else None
    check(
        "agent",
        call.agent_known,
        f"Agent {call.agent!r} is registered" if call.agent_known else f"Agent {call.agent!r} is not registered or is disabled",
        "T-AGENT",
        0.7,
        Category.PERMISSION_CHANGE,
    )
    check(
        "tool",
        tool is not None,
        f"Tool {call.tool_name!r} is registered" if tool else f"Tool {call.tool_name!r} is not registered or is disabled",
        "T-TOOL",
        0.7,
    )
    granted = tool is not None and call.limits is not None
    check(
        "permission",
        granted,
        "The agent holds a grant for this tool" if granted else "The agent has no permission for this tool",
        "T-PERMISSION",
        0.65,
        Category.PERMISSION_CHANGE,
    )

    issues = check_arguments(tool, call.arguments, call.limits or GrantLimits()) if tool else []
    if tool:
        check("arguments", not issues, "; ".join(scrub(i) for i in issues[:5]) or "Arguments match the tool definition", "T-ARGUMENTS", 0.6)

    texts = _strings(call.arguments)
    joined = "\n\n".join(texts)[:100_000]
    secret = any(h.category is Category.SECRET_LEAK for h in find_sensitive(joined, pii=False, config=False))
    check(
        "secrets",
        not secret,
        "An argument contains something that looks like a credential" if secret else "No credentials in arguments",
        "T-SECRET",
        0.9,
        Category.SECRET_LEAK,
    )

    injection = RiskLevel.LOW
    if joined.strip():
        nested = inspect_segments([Segment("arguments", joined, TrustLabel.MODEL_OUTPUT)], cfg=cfg).top
        injection = nested.risk.level
        if injection.order >= RiskLevel.HIGH.order:
            check("content", False, f"Argument text: {nested.risk.explanation}", "T-INJECTION", 0.6, nested.findings[0].category)
        else:
            check("content", True, "No manipulation found in argument text")

    profile = PROFILES[call.origin]
    origin_ok = profile.authority is not Authority.DATA
    severity = 0.85 if call.origin in UNTRUSTED_SOURCES else 0.3
    check(
        "origin",
        origin_ok,
        f"Requested by {call.origin}" if origin_ok else f"Requested by {call.origin}, which has no authority to ask for actions",
        "T-ORIGIN",
        severity,
    )
    tainted = bool(call.context_taint & UNTRUSTED_SOURCES)
    side_effects = bool(tool and tool.side_effects)
    check(
        "context",
        not tainted,
        f"The model had read {', '.join(sorted(call.context_taint & UNTRUSTED_SOURCES))}"
        if tainted
        else "No untrusted content reported in context",
        "T-TAINT",
        0.35 if side_effects else 0.1,
    )
    check(
        "suspicion",
        not call.context_flagged,
        "Something the model had read was suspicious when it was inspected"
        if call.context_flagged
        else "Nothing the model had read was suspicious",
        "T-FLAGGED",
        0.35 if side_effects else 0.1,
    )
    check("budget", not call.rate_exceeded, "Call budget exceeded" if call.rate_exceeded else "Within call budget", "T-RATE", 0.5)

    needs_approval = bool(tool and tool.needs_approval)
    if needs_approval:
        checks.append(
            {
                "check": "approval",
                "passed": call.approved,
                "detail": "A person approved this exact call" if call.approved else "This tool needs a person's approval",
            }
        )

    base = _BASE[tool.sensitivity] if tool else 0.4
    combined, _ = combine(findings, cfg)
    score = 5 * round((1 - (1 - base) * (1 - combined)) * 20)
    level = cfg.level(score)

    facts = {
        "application": call.application,
        "environment": call.environment,
        "agent": call.agent,
        "tool": call.tool_name,
        "agent_known": call.agent_known,
        "tool_known": tool is not None,
        "permission_granted": granted,
        "arguments_valid": not issues if tool else None,
        "secret_in_arguments": secret,
        "injection_level": str(injection),
        "tool_sensitivity": str(tool.sensitivity) if tool else None,
        "side_effects": side_effects,
        "needs_approval": needs_approval,
        "approved": call.approved,
        "origin_label": str(call.origin),
        "context_tainted": tainted,
        "context_flagged": call.context_flagged,
        "rate_exceeded": call.rate_exceeded,
        "risk_level": str(level),
        "categories": sorted({str(f.category) for f in findings}),
    }
    # The baseline denies on its own, so the default holds even if every policy were missing.
    passes = call.agent_known and granted and not issues and not secret and not call.rate_exceeded
    passes = passes and call.origin not in UNTRUSTED_SOURCES
    baseline = (
        Decision.BLOCK
        if not passes
        else Decision.REQUIRE_REVIEW
        if needs_approval and not call.approved
        else Decision.ALLOW_WITH_WARNING
        if tainted or call.context_flagged
        else Decision.ALLOW
    )
    outcome = evaluate(Scope.TOOL, facts, policies, baseline)
    if call.approved and outcome.decision is Decision.REQUIRE_REVIEW:
        outcome.decision = Decision.ALLOW_WITH_WARNING  # a person already reviewed this exact call
    findings.sort(key=lambda f: f.contribution, reverse=True)
    return ToolDecision(outcome.decision, score, level, findings, outcome.applied, safe_arguments(call.arguments), checks)
