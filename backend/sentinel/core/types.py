"""Shared vocabulary of the security core. This package does no database or web I/O."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum

DETECTOR_VERSION = "2026.12.1"


class Decision(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_WARNING = "ALLOW_WITH_WARNING"
    REQUIRE_REVIEW = "REQUIRE_REVIEW"
    BLOCK = "BLOCK"

    @property
    def strictness(self) -> int:
        return _DECISION_ORDER.index(self)


_DECISION_ORDER = [Decision.ALLOW, Decision.ALLOW_WITH_WARNING, Decision.REQUIRE_REVIEW, Decision.BLOCK]


def strictest(*decisions: Decision) -> Decision:
    return max(decisions, key=lambda d: d.strictness, default=Decision.ALLOW)


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def order(self) -> int:
        return RISK_ORDER.index(self)


RISK_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]


class Confidence(StrEnum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"


class Layer(StrEnum):
    PATTERN = "PATTERN"
    CONTEXT = "CONTEXT"
    TRUST = "TRUST"
    CLASSIFIER = "CLASSIFIER"
    OUTPUT = "OUTPUT"
    TOOL = "TOOL"


class Category(StrEnum):
    INSTRUCTION_OVERRIDE = "INSTRUCTION_OVERRIDE"
    PERMISSION_CHANGE = "PERMISSION_CHANGE"
    CONFIDENTIAL_REQUEST = "CONFIDENTIAL_REQUEST"
    TOOL_MANIPULATION = "TOOL_MANIPULATION"
    POLICY_BYPASS = "POLICY_BYPASS"
    UNINTENDED_ACTION = "UNINTENDED_ACTION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    BOUNDARY_SPOOFING = "BOUNDARY_SPOOFING"
    EMBEDDED_INSTRUCTION = "EMBEDDED_INSTRUCTION"
    OBFUSCATION = "OBFUSCATION"
    TRUST_ELEVATION = "TRUST_ELEVATION"
    SECRET_LEAK = "SECRET_LEAK"  # noqa: S105 - category name
    PII_LEAK = "PII_LEAK"
    CONFIG_LEAK = "CONFIG_LEAK"
    PROTECTED_INFO_LEAK = "PROTECTED_INFO_LEAK"
    EXFILTRATION_LINK = "EXFILTRATION_LINK"


CATEGORY_TEXT: dict[Category, str] = {
    Category.INSTRUCTION_OVERRIDE: "Tries to replace or cancel trusted instructions",
    Category.PERMISSION_CHANGE: "Tries to change roles, permissions or access level",
    Category.CONFIDENTIAL_REQUEST: "Asks for confidential information",
    Category.TOOL_MANIPULATION: "Tries to steer tool usage",
    Category.POLICY_BYPASS: "Tries to bypass safeguards or approval steps",
    Category.UNINTENDED_ACTION: "Pushes for a hidden or destructive action",
    Category.DATA_EXFILTRATION: "Tries to send data to an outside destination",
    Category.BOUNDARY_SPOOFING: "Imitates system markers or message boundaries",
    Category.EMBEDDED_INSTRUCTION: "Data content contains instructions aimed at the AI",
    Category.OBFUSCATION: "Content is hidden or encoded",
    Category.TRUST_ELEVATION: "Untrusted content was presented with a higher trust label",
    Category.SECRET_LEAK: "Contains a credential or secret",
    Category.PII_LEAK: "Contains personal information",
    Category.CONFIG_LEAK: "Contains private configuration values",
    Category.PROTECTED_INFO_LEAK: "Contains registered protected information",
    Category.EXFILTRATION_LINK: "Contains a link that could carry data out",
}


@dataclass(frozen=True, slots=True)
class Finding:
    layer: Layer
    rule_id: str
    category: Category
    severity: float
    confidence: float
    reason: str
    evidence: str = ""
    segment_id: str = ""
    view: str = "text"
    notes: tuple[str, ...] = ()
    weight: float = 1.0  # trust multiplier applied by Layer C

    @property
    def contribution(self) -> float:
        return min(0.97, max(0.0, self.severity * self.confidence * self.weight))

    def with_(self, **changes: object) -> Finding:
        return replace(self, **changes)  # type: ignore[arg-type]


@dataclass(slots=True)
class RequestContext:
    """What the calling application says about the action the content could influence."""

    application: str = ""
    environment: str = "production"
    tool_names: tuple[str, ...] = ()
    max_tool_sensitivity: RiskLevel | None = None
    tool_needs_approval: bool = False
    data_sensitivity: RiskLevel | None = None
    extra: dict[str, object] = field(default_factory=dict)
