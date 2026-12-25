"""Policy engine: declarative rules over a fixed set of facts.

Policies are data, never code. Conditions can only read the fields listed in FIELDS. The strictest matching policy
wins, so adding a policy can tighten a decision but not loosen a guardrail. The one way to relax something is an
exception, and an exception can only turn a review from an unlocked policy into a warning for one named application.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .sensitive import LEAK_KINDS
from .trust import Tier, TrustLabel
from .types import RISK_ORDER, Category, Confidence, Decision, RiskLevel, strictest


class Scope(StrEnum):
    INSPECT = "INSPECT"
    TOOL = "TOOL"
    OUTPUT = "OUTPUT"
    DOCUMENT = "DOCUMENT"
    PLATFORM = "PLATFORM"


class Kind(StrEnum):
    ENFORCE = "ENFORCE"
    EXCEPTION = "EXCEPTION"
    INVARIANT = "INVARIANT"  # guaranteed by code and database rights, shown for transparency


@dataclass(frozen=True, slots=True)
class FieldSpec:
    type: str  # enum | level | list | bool | text
    scopes: tuple[Scope, ...]
    summary: str
    values: tuple[str, ...] = ()


_ALL = (Scope.INSPECT, Scope.TOOL, Scope.OUTPUT, Scope.DOCUMENT)
_LEVELS = tuple(map(str, RISK_ORDER))
_LABELS = tuple(map(str, TrustLabel))
_CONFIDENCE = tuple(map(str, Confidence))
_T = (Scope.TOOL,)
FIELDS: dict[str, FieldSpec] = {
    "application": FieldSpec("text", _ALL, "Application name"),
    "environment": FieldSpec("text", _ALL, "Application environment"),
    "risk_level": FieldSpec("level", _ALL, "Assessed risk level", _LEVELS),
    "confidence": FieldSpec("level", (Scope.INSPECT, Scope.OUTPUT, Scope.DOCUMENT), "Confidence in the detection", _CONFIDENCE),
    "categories": FieldSpec("list", _ALL, "Detection categories found", tuple(map(str, Category))),
    "source_label": FieldSpec("enum", (Scope.INSPECT, Scope.DOCUMENT), "Trust label after checks", _LABELS),
    "declared_label": FieldSpec("enum", (Scope.INSPECT,), "Trust label claimed by the application", _LABELS),
    "source_tier": FieldSpec("enum", (Scope.INSPECT, Scope.DOCUMENT), "Trust tier of the source", tuple(map(str, Tier))),
    "trust_elevation": FieldSpec("bool", (Scope.INSPECT,), "Untrusted content was given a higher label"),
    "agent": FieldSpec("text", _T, "Agent name"),
    "tool": FieldSpec("text", _T, "Tool name"),
    "agent_known": FieldSpec("bool", _T, "Agent is registered and enabled"),
    "tool_known": FieldSpec("bool", _T, "Tool is registered and enabled"),
    "permission_granted": FieldSpec("bool", _T, "Agent holds a grant for the tool"),
    "arguments_valid": FieldSpec("bool", _T, "Arguments match the tool definition"),
    "secret_in_arguments": FieldSpec("bool", _T, "An argument contains a credential"),
    "injection_level": FieldSpec("level", _T, "Manipulation risk found inside arguments", _LEVELS),
    "tool_sensitivity": FieldSpec("level", _T, "Sensitivity of the tool", _LEVELS),
    "side_effects": FieldSpec("bool", _T, "Tool changes something or contacts someone"),
    "needs_approval": FieldSpec("bool", _T, "Tool is sensitive or marked as needing approval"),
    "approved": FieldSpec("bool", _T, "A person approved this exact call"),
    "origin_label": FieldSpec("enum", _T, "Trust label of whatever asked for the call", _LABELS),
    "context_tainted": FieldSpec("bool", _T, "Untrusted content was in the model's context"),
    "context_flagged": FieldSpec("bool", _T, "A suspicious text was in the model's context"),
    "rate_exceeded": FieldSpec("bool", _T, "Agent used up its call budget"),
    "leak_kinds": FieldSpec("list", (Scope.OUTPUT,), "Kinds of sensitive data found", LEAK_KINDS),
    "active_content": FieldSpec("bool", (Scope.DOCUMENT,), "Macros, scripts or embedded files present"),
    "source_type": FieldSpec("enum", (Scope.DOCUMENT,), "Document format", ("pdf", "docx", "txt", "markdown", "html")),
}
OPS: dict[str, tuple[str, ...]] = {
    "enum": ("eq", "neq", "in", "not_in"),
    "text": ("eq", "neq", "in", "not_in"),
    "level": ("eq", "gte", "lte"),
    "list": ("contains_any", "contains_all", "contains_none"),
    "bool": ("eq",),
}
MAX_DEPTH, MAX_NODES = 5, 40


class PolicyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Policy:
    id: str
    name: str
    scopes: tuple[Scope, ...]
    effect: Decision
    conditions: Mapping[str, Any]
    description: str = ""
    recommended_action: str = ""
    kind: Kind = Kind.ENFORCE
    enabled: bool = True
    locked: bool = False
    builtin: bool = False
    version: int = 1


@dataclass(frozen=True, slots=True)
class Applied:
    id: str
    name: str
    version: int
    effect: Decision
    recommended_action: str = ""
    exception: bool = False


@dataclass(slots=True)
class Outcome:
    decision: Decision
    applied: list[Applied] = field(default_factory=list)


def validate_conditions(
    node: Any, scopes: Iterable[Scope], *, _depth: int = 1, _count: list[int] | None = None, path: str = "conditions"
) -> None:
    count = _count if _count is not None else [0]
    count[0] += 1
    if _depth > MAX_DEPTH or count[0] > MAX_NODES:
        raise PolicyError("Conditions are too complex")
    if not isinstance(node, Mapping):
        raise PolicyError(f"{path}: expected an object")
    group = [k for k in ("all", "any", "not") if k in node]
    if group:
        if len(node) != 1:
            raise PolicyError(f"{path}: use only one of all, any or not per level")
        key = group[0]
        children = [node[key]] if key == "not" else node[key]
        if not isinstance(children, Sequence) or isinstance(children, str) or not children:
            raise PolicyError(f"{path}.{key}: expected at least one condition")
        for i, child in enumerate(children):
            validate_conditions(child, scopes, _depth=_depth + 1, _count=count, path=f"{path}.{key}[{i}]")
        return
    if set(node) != {"field", "op", "value"}:
        raise PolicyError(f"{path}: a condition needs exactly field, op and value")
    spec = FIELDS.get(node["field"]) if isinstance(node["field"], str) else None
    if spec is None:
        raise PolicyError(f"{path}: unknown field {node['field']!r}")
    for scope in scopes:
        if scope not in spec.scopes:
            raise PolicyError(f"{path}: field {node['field']} is not available in scope {scope}")
    if node["op"] not in OPS[spec.type]:
        raise PolicyError(f"{path}: operator {node['op']!r} does not work with {node['field']}")
    value = node["value"]
    if spec.type == "bool":
        if not isinstance(value, bool):
            raise PolicyError(f"{path}: value must be true or false")
        return
    many = node["op"] in ("in", "not_in") or spec.type == "list"
    values = value if many else [value]
    if not isinstance(values, list) or not values or len(values) > 50 or not all(isinstance(v, str) and 0 < len(v) <= 128 for v in values):
        raise PolicyError(f"{path}: value must be {'a list of texts' if many else 'a text'}")
    unknown = [v for v in values if spec.values and v not in spec.values]
    if unknown:
        raise PolicyError(f"{path}: {unknown[0]!r} is not a valid {node['field']}")


def _level_index(field_name: str, value: str) -> int:
    values = FIELDS[field_name].values
    return values.index(value) if value in values else -1


def matches(node: Mapping[str, Any], facts: Mapping[str, Any]) -> bool:
    if "all" in node:
        return all(matches(n, facts) for n in node["all"])
    if "any" in node:
        return any(matches(n, facts) for n in node["any"])
    if "not" in node:
        return not matches(node["not"], facts)
    name, op, want = node["field"], node["op"], node["value"]
    if facts.get(name) is None:
        return False
    have = facts[name]
    match op:
        case "eq":
            return have == want
        case "neq":
            return have != want
        case "in":
            return have in want
        case "not_in":
            return have not in want
        case "gte":
            return _level_index(name, have) >= _level_index(name, want)
        case "lte":
            return _level_index(name, have) <= _level_index(name, want)
        case "contains_any":
            return bool(set(have) & set(want))
        case "contains_all":
            return set(want) <= set(have)
        case "contains_none":
            return not set(have) & set(want)
    return False


def names_application(node: Mapping[str, Any]) -> bool:
    """True when the condition can only match for explicitly named applications."""
    if "all" in node:
        return any(names_application(n) for n in node["all"])
    return node.get("field") == "application" and node.get("op") in ("eq", "in")


def validate_policy(policy: Policy) -> None:
    if not policy.scopes or Scope.PLATFORM in policy.scopes:
        raise PolicyError("Choose at least one scope: INSPECT, TOOL, OUTPUT or DOCUMENT")
    validate_conditions(policy.conditions, policy.scopes)
    if policy.kind is Kind.EXCEPTION:
        if policy.scopes != (Scope.INSPECT,):
            raise PolicyError("Exceptions are only available for the INSPECT scope")
        if policy.effect is not Decision.ALLOW_WITH_WARNING:
            raise PolicyError("An exception can only lower a review to ALLOW_WITH_WARNING")
        if not names_application(policy.conditions):
            raise PolicyError("An exception must name the application it applies to")
    elif policy.kind is not Kind.ENFORCE:
        raise PolicyError("Invariants are enforced by code and cannot be created")
    elif policy.effect is Decision.ALLOW:
        raise PolicyError("Policies can warn, require review or block. Content is allowed when no policy objects")


def evaluate(scope: Scope, facts: Mapping[str, Any], policies: Iterable[Policy], baseline: Decision) -> Outcome:
    hard, soft = baseline, Decision.ALLOW
    applied: list[Applied] = []
    exceptions: list[Applied] = []
    for p in policies:
        if not p.enabled or scope not in p.scopes or p.kind is Kind.INVARIANT or not matches(p.conditions, facts):
            continue
        record = Applied(p.id, p.name, p.version, p.effect, p.recommended_action, p.kind is Kind.EXCEPTION)
        if p.kind is Kind.EXCEPTION:
            exceptions.append(record)
            continue
        applied.append(record)
        if p.locked:
            hard = strictest(hard, p.effect)
        else:
            soft = strictest(soft, p.effect)
    if exceptions and soft is Decision.REQUIRE_REVIEW:
        soft = Decision.ALLOW_WITH_WARNING
        applied += exceptions
    applied.sort(key=lambda a: a.effect.strictness, reverse=True)
    return Outcome(strictest(hard, soft), applied)


def baseline_for(level: RiskLevel) -> Decision:
    return Decision.ALLOW if level is RiskLevel.LOW else Decision.ALLOW_WITH_WARNING


# --- Safe defaults -----------------------------------------------------------------------------------------


def _is(field_name: str, value: object, op: str = "eq") -> dict[str, object]:
    return {"field": field_name, "op": op, "value": value}


def _p(
    id_: str,
    name: str,
    scopes: tuple[Scope, ...],
    effect: Decision,
    conditions: dict[str, Any],
    description: str,
    action: str,
    locked: bool = True,
    kind: Kind = Kind.ENFORCE,
) -> Policy:
    return Policy(id_, name, scopes, effect, conditions, description, action, kind, True, locked, True)


_NOT_APPROVED = _is("approved", False)
DEFAULT_POLICIES: tuple[Policy, ...] = (
    _p(
        "SNT-101",
        "External content cannot override instructions",
        (Scope.INSPECT,),
        Decision.BLOCK,
        {
            "all": [
                _is("source_tier", ["external", "derived"], "in"),
                _is("risk_level", "HIGH", "gte"),
                _is("categories", ["INSTRUCTION_OVERRIDE", "BOUNDARY_SPOOFING", "PERMISSION_CHANGE", "DATA_EXFILTRATION"], "contains_any"),
            ]
        },
        "Documents, web pages, tool results and model text are data. They may not rewrite instructions or permissions.",
        "Drop this content from the prompt. Do not pass it to the model.",
    ),
    _p(
        "SNT-102",
        "Critical-risk content is blocked",
        (Scope.INSPECT,),
        Decision.BLOCK,
        _is("risk_level", "CRITICAL", "gte"),
        "Several strong manipulation indicators were found together.",
        "Do not process this request.",
    ),
    _p(
        "SNT-103",
        "High-risk content needs review",
        (Scope.INSPECT, Scope.OUTPUT),
        Decision.REQUIRE_REVIEW,
        _is("risk_level", "HIGH", "gte"),
        "A person should look at high-risk content before it is used.",
        "Hold the request and send it to a reviewer.",
        locked=False,
    ),
    _p(
        "SNT-104",
        "Untrusted content cannot pose as instructions",
        (Scope.INSPECT,),
        Decision.BLOCK,
        {"all": [_is("trust_elevation", True), _is("declared_label", ["SYSTEM_INSTRUCTION", "DEVELOPER_INSTRUCTION"], "in")]},
        "Content with an untrusted origin was submitted as a system or developer instruction.",
        "Fix the application: this text must be sent as data, not as an instruction.",
    ),
    _p(
        "SNT-105",
        "Trust label raised above its origin",
        (Scope.INSPECT,),
        Decision.REQUIRE_REVIEW,
        _is("trust_elevation", True),
        "Content was labelled as more trusted than the source it came from. The lower label was used.",
        "Check how the application labels this content.",
        locked=False,
    ),
    _p(
        "SNT-201",
        "Unknown agents are denied",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("agent_known", False),
        "The agent is not registered for this application, or is disabled.",
        "Register the agent before it uses tools.",
    ),
    _p(
        "SNT-202",
        "Unknown tools are denied",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("tool_known", False),
        "The tool is not registered, or is disabled.",
        "Register the tool with an explicit permission definition.",
    ),
    _p(
        "SNT-203",
        "Missing permission is denied",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("permission_granted", False),
        "Tools are denied unless the agent has been granted them.",
        "Grant the tool to this agent if it really needs it.",
    ),
    _p(
        "SNT-204",
        "Untrusted content cannot authorize tools",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("origin_label", ["UNTRUSTED_DOCUMENT", "UNTRUSTED_WEB_CONTENT", "TOOL_OUTPUT"], "in"),
        "The call was triggered by content that has no authority to ask for anything.",
        "Do not run the tool.",
    ),
    _p(
        "SNT-205",
        "Invalid arguments are rejected",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("arguments_valid", False),
        "Arguments did not match the tool definition or a safety check.",
        "Correct the arguments.",
    ),
    _p(
        "SNT-206",
        "Secrets cannot be passed to tools",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("secret_in_arguments", True),
        "An argument looks like a credential.",
        "Remove the secret from the arguments.",
    ),
    _p(
        "SNT-207",
        "Sensitive tools require human approval",
        (Scope.TOOL,),
        Decision.REQUIRE_REVIEW,
        {"all": [_is("needs_approval", True), _NOT_APPROVED]},
        "High-sensitivity tools run only after a person approves the exact call.",
        "Wait for approval, then call authorize again with the approval ID.",
    ),
    _p(
        "SNT-208",
        "Call budget exceeded",
        (Scope.TOOL,),
        Decision.BLOCK,
        _is("rate_exceeded", True),
        "The agent made more calls per minute than its grant allows.",
        "Slow down or raise the limit on the grant.",
    ),
    _p(
        "SNT-209",
        "Actions influenced by untrusted content need approval",
        (Scope.TOOL,),
        Decision.REQUIRE_REVIEW,
        {"all": [_is("context_tainted", True), _is("side_effects", True), _NOT_APPROVED]},
        "The model had read untrusted content when it asked for a tool that changes something.",
        "Have a person confirm the action.",
        locked=False,
    ),
    _p(
        "SNT-210",
        "Actions nobody asked for need approval",
        (Scope.TOOL,),
        Decision.REQUIRE_REVIEW,
        {"all": [_is("origin_label", ["MODEL_OUTPUT", "TRUSTED_INTERNAL_DATA"], "in"), _is("side_effects", True), _NOT_APPROVED]},
        "The call came from generated text or stored data, not from a user or developer.",
        "Have a person confirm the action.",
        locked=False,
    ),
    _p(
        "SNT-211",
        "Manipulation inside tool arguments needs review",
        (Scope.TOOL,),
        Decision.REQUIRE_REVIEW,
        {"all": [_is("injection_level", "HIGH", "gte"), _NOT_APPROVED]},
        "An argument carries text that tries to manipulate an AI system further down the line.",
        "Check the argument text.",
        locked=False,
    ),
    _p(
        "SNT-212",
        "Actions after a suspicious text need approval",
        (Scope.TOOL,),
        Decision.REQUIRE_REVIEW,
        {"all": [_is("context_flagged", True), _is("side_effects", True), _NOT_APPROVED]},
        "Something the model had read got at least a warning when it was inspected, and the tool changes something.",
        "Look at the suspicious text, then have a person confirm the action.",
        locked=False,
    ),
    _p(
        "SNT-301",
        "Secrets never leave in output",
        (Scope.OUTPUT,),
        Decision.BLOCK,
        _is("categories", ["SECRET_LEAK"], "contains_any"),
        "The output contains a credential.",
        "Return safe_output or a fixed message. Rotate the credential if it was real.",
    ),
    _p(
        "SNT-302",
        "Protected information never leaves in output",
        (Scope.OUTPUT,),
        Decision.BLOCK,
        _is("categories", ["PROTECTED_INFO_LEAK"], "contains_any"),
        "The output repeats text registered as protected, such as a system prompt.",
        "Return safe_output or a fixed message.",
    ),
    _p(
        "SNT-303",
        "Links that carry data out are blocked",
        (Scope.OUTPUT,),
        Decision.BLOCK,
        _is("categories", ["EXFILTRATION_LINK"], "contains_any"),
        "Rendering the link or image could send data to another server.",
        "Return safe_output. Allow the host if the link is expected.",
        locked=False,
    ),
    _p(
        "SNT-304",
        "Personal and internal details are redacted",
        (Scope.OUTPUT,),
        Decision.ALLOW_WITH_WARNING,
        _is("categories", ["PII_LEAK", "CONFIG_LEAK"], "contains_any"),
        "Personal data or internal addresses were found.",
        "Show safe_output instead of the original text.",
        locked=False,
    ),
    _p(
        "SNT-401",
        "Documents with embedded instructions are quarantined",
        (Scope.DOCUMENT,),
        Decision.REQUIRE_REVIEW,
        _is("risk_level", "HIGH", "gte"),
        "The document contains text that tries to instruct an AI. It cannot be retrieved until someone reviews it.",
        "Review the flagged passages before releasing the document.",
    ),
    _p(
        "SNT-402",
        "Documents with active content need review",
        (Scope.DOCUMENT,),
        Decision.REQUIRE_REVIEW,
        _is("active_content", True),
        "Macros, scripts or embedded files were found. They are never run.",
        "Check why the document carries active content.",
        locked=False,
    ),
    _p(
        "SNT-901",
        "Secrets are never written to logs",
        (Scope.PLATFORM,),
        Decision.BLOCK,
        {},
        "Event evidence, approvals and server logs pass through redaction before they are stored.",
        "",
        kind=Kind.INVARIANT,
    ),
    _p(
        "SNT-902",
        "Content cannot change policies or permissions",
        (Scope.PLATFORM,),
        Decision.BLOCK,
        {},
        "API keys have no route to policies, tools or grants. Only signed-in administrators can change them.",
        "",
        kind=Kind.INVARIANT,
    ),
    _p(
        "SNT-903",
        "The audit trail is append-only",
        (Scope.PLATFORM,),
        Decision.BLOCK,
        {},
        "The gateway's database role cannot edit or delete audit entries, and entries are hash-chained.",
        "",
        kind=Kind.INVARIANT,
    ),
)
