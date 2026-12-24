"""What goes in and what comes back. ``raw`` always holds the complete response."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ALLOWED = ("ALLOW", "ALLOW_WITH_WARNING")
#: Labels of content that may carry somebody else's words.
OUTSIDE = ("UNTRUSTED_DOCUMENT", "UNTRUSTED_WEB_CONTENT", "TOOL_OUTPUT")


@dataclass(frozen=True)
class Segment:
    """One piece of content with its origin. Use the named constructors: they pick the right trust label."""

    content: str
    trust_label: str
    id: str | None = None
    origin: dict[str, str] = field(default_factory=dict)
    parent_ids: tuple[str, ...] = ()
    operation: str = "DIRECT"

    @classmethod
    def system(cls, content: str) -> Segment:
        """Your system prompt. Needs a key with the assert:trusted scope."""
        return cls(content, "SYSTEM_INSTRUCTION")

    @classmethod
    def developer(cls, content: str) -> Segment:
        return cls(content, "DEVELOPER_INSTRUCTION")

    @classmethod
    def user(cls, content: str) -> Segment:
        return cls(content, "USER_INPUT")

    @classmethod
    def document(cls, content: str, title: str = "") -> Segment:
        return cls(content, "UNTRUSTED_DOCUMENT", origin={"type": "document", "title": title[:200]})

    @classmethod
    def web(cls, content: str, url: str = "") -> Segment:
        return cls(content, "UNTRUSTED_WEB_CONTENT", origin={"type": "web", "uri": url[:500]})

    @classmethod
    def tool_output(cls, content: str, tool: str = "") -> Segment:
        return cls(content, "TOOL_OUTPUT", origin={"type": "tool", "title": tool[:200]}, operation="TOOL_RESULT")

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"content": self.content, "trust_label": self.trust_label, "operation": self.operation}
        if self.id:
            out["id"] = self.id
        if self.origin:
            out["origin"] = self.origin
        if self.parent_ids:
            out["parent_ids"] = list(self.parent_ids)
        return out


@dataclass(frozen=True)
class Reason:
    code: str
    category: str
    layer: str
    message: str
    strength: str
    segment_id: str = ""


@dataclass(frozen=True)
class InspectedSegment:
    segment_id: str
    declared_label: str
    effective_label: str
    decision: str
    risk_score: int
    may_instruct: bool

    @property
    def allowed(self) -> bool:
        return self.decision in ALLOWED


@dataclass(frozen=True)
class _Decision:
    request_id: str
    decision: str
    risk_score: int
    risk_level: str
    reasons: tuple[Reason, ...]
    recommended_action: str
    raw: dict[str, Any] = field(repr=False)

    @property
    def allowed(self) -> bool:
        """True for ALLOW and ALLOW_WITH_WARNING. A low score is not proof that content is safe."""
        return self.decision in ALLOWED

    @staticmethod
    def _base(data: dict[str, Any]) -> dict[str, Any]:
        reasons = tuple(
            Reason(r["code"], r["category"], r["layer"], r["message"], r["strength"], r.get("segment_id", "")) for r in data["reasons"]
        )
        return {
            **{k: data[k] for k in ("request_id", "decision", "risk_score", "risk_level", "recommended_action")},
            "reasons": reasons,
            "raw": data,
        }


@dataclass(frozen=True)
class Inspection(_Decision):
    segments: tuple[InspectedSegment, ...] = ()
    safe_context: list[dict[str, str]] | None = None

    @classmethod
    def parse(cls, data: dict[str, Any]) -> Inspection:
        names = ("segment_id", "declared_label", "effective_label", "decision", "risk_score", "may_instruct")
        return cls(
            **cls._base(data),
            segments=tuple(InspectedSegment(**{n: s[n] for n in names}) for s in data["segments"]),
            safe_context=data.get("safe_context"),
        )

    @property
    def segment_ids(self) -> list[str]:
        return [s.segment_id for s in self.segments]


@dataclass(frozen=True)
class Authorization(_Decision):
    approval_id: str | None = None
    checks: tuple[dict[str, Any], ...] = ()

    @classmethod
    def parse(cls, data: dict[str, Any]) -> Authorization:
        return cls(**cls._base(data), approval_id=data.get("approval_id"), checks=tuple(data["checks"]))

    @property
    def needs_review(self) -> bool:
        return self.decision == "REQUIRE_REVIEW"


@dataclass(frozen=True)
class OutputCheck(_Decision):
    safe_output: str = ""
    found: dict[str, int] = field(default_factory=dict)
    segment_id: str = ""

    @classmethod
    def parse(cls, data: dict[str, Any]) -> OutputCheck:
        return cls(**cls._base(data), safe_output=data["safe_output"], found=data["found"], segment_id=data["segment_id"])


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    status: str
    risk_level: str
    flagged_count: int
    raw: dict[str, Any] = field(repr=False)

    @property
    def available(self) -> bool:
        return self.status in ("AVAILABLE", "RELEASED")

    @classmethod
    def parse(cls, data: dict[str, Any]) -> Document:
        return cls(data["id"], data["title"], data["status"], data["risk_level"], data["flagged_count"], data)


@dataclass(frozen=True)
class Passage:
    segment_id: str
    text: str
    title: str
    location: str
    trust_label: str


@dataclass(frozen=True)
class Retrieval:
    request_id: str
    passages: tuple[Passage, ...]
    withheld: int

    @classmethod
    def parse(cls, data: dict[str, Any]) -> Retrieval:
        passages = tuple(Passage(p["segment_id"], p["text"], p["title"], p["location"], p["trust_label"]) for p in data["passages"])
        return cls(data["request_id"], passages, data["withheld"])
