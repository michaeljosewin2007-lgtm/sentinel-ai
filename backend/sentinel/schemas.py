"""Request and response models of the public API."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .core.sensitive import PII_KINDS
from .core.tools import TOOL_NAME, GrantLimits, ParamSpec
from .core.trust import TrustLabel
from .core.types import Decision, RiskLevel
from .services.safe import clean_text

Text = Annotated[str, AfterValidator(clean_text)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80, pattern=r"^[\w][\w .:/@\-]*$")]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500), AfterValidator(clean_text)]
SegmentId = Annotated[str, StringConstraints(pattern=r"^[\w.:#\-]{1,64}$")]
Operation = Literal["DIRECT", "RETRIEVE", "SUMMARIZE", "TRANSLATE", "MERGE", "TRANSFORM", "TOOL_RESULT", "GENERATE"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Gateway ----------------------------------------------------------------------------------------------


class Origin(Strict):
    type: Annotated[str, StringConstraints(max_length=40), AfterValidator(clean_text)] = ""
    uri: Annotated[str, StringConstraints(max_length=500), AfterValidator(clean_text)] = ""
    title: Annotated[str, StringConstraints(max_length=200), AfterValidator(clean_text)] = ""


class SegmentIn(Strict):
    content: Text = Field(min_length=1)
    trust_label: TrustLabel
    id: SegmentId | None = Field(None, description="Your own reference. Other segments of this request can name it as a parent.")
    origin: Origin = Origin()
    parent_ids: list[SegmentId] = Field(default_factory=list, max_length=50, description="Segments this content was made from")
    operation: Operation = "DIRECT"


class InspectIn(Strict):
    text: Text | None = Field(None, min_length=1, description="Shortcut for a single USER_INPUT segment")
    segments: list[SegmentIn] = Field(default_factory=list, max_length=50)
    agent: Name | None = None
    tools: list[Annotated[str, StringConstraints(max_length=64)]] = Field(
        default_factory=list, max_length=100, description="Tools the model could reach"
    )
    data_sensitivity: RiskLevel | None = Field(None, description="How sensitive the data behind this request is")
    include_safe_context: bool = Field(False, description="Also return chat messages with untrusted content fenced as data")

    @model_validator(mode="after")
    def _one(self) -> InspectIn:
        if (self.text is None) == (not self.segments):
            raise ValueError("Send either text or segments")
        ids = [s.id for s in self.segments if s.id]
        if len(ids) != len(set(ids)):
            raise ValueError("Segment ids must be unique within a request")
        return self


class Reason(BaseModel):
    code: str
    category: str
    layer: str
    message: str
    segment_id: str = ""
    strength: Literal["weak", "moderate", "strong"]
    notes: list[str] = []


class Evidence(BaseModel):
    segment_id: str
    code: str
    found_in: str
    excerpt: str


class PolicyRef(BaseModel):
    id: str
    name: str
    version: int
    effect: Decision
    exception: bool = False


class RiskFactor(BaseModel):
    name: str
    level: str
    points: int
    explanation: str


class DecisionOut(BaseModel):
    request_id: str
    decision: Decision
    risk_score: int = Field(description="0 to 100 in steps of 5. Orders requests by concern, it is not a probability")
    risk_level: RiskLevel
    confidence: str
    reasons: list[Reason]
    evidence: list[Evidence]
    policies_applied: list[PolicyRef]
    recommended_action: str
    timestamp: datetime
    latency_ms: float
    notice: str = "A low score does not prove that content is safe. Keep tool authorization and output checks in place."


class SegmentOut(BaseModel):
    id: str | None
    segment_id: str
    declared_label: TrustLabel
    effective_label: TrustLabel
    tainted_by: list[TrustLabel]
    label_adjustments: list[str]
    decision: Decision
    risk_score: int
    risk_level: RiskLevel
    may_instruct: bool


class InspectOut(DecisionOut):
    segments: list[SegmentOut]
    risk_factors: list[RiskFactor]
    explanation: str
    model_check: str | None = None
    safe_context: list[dict[str, str]] | None = None


class AuthorizeIn(Strict):
    agent: Name
    tool: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    arguments: dict[str, Any] = Field(default_factory=dict)
    origin: TrustLabel = Field(description="Who asked for this action: the trust label of the instruction behind the call")
    origin_segment_ids: list[SegmentId] = Field(default_factory=list, max_length=50, description="Segments that contain the instruction")
    context_segment_ids: list[SegmentId] | None = Field(
        None, max_length=200, description="Everything the model had read. Send [] if it read nothing else"
    )
    approval_id: Annotated[str, StringConstraints(max_length=32)] | None = None


class Check(BaseModel):
    check: str
    passed: bool
    detail: str


class AuthorizeOut(DecisionOut):
    allowed: bool
    checks: list[Check]
    approval_id: str | None = None
    approval_expires_at: datetime | None = None


class OutputIn(Strict):
    output: Text = Field(min_length=1)
    protected_context: list[Text] = Field(
        default_factory=list, max_length=10, description="Texts that must not appear, such as the system prompt. Not stored"
    )
    allowed_kinds: list[str] = Field(default_factory=list, max_length=20, description="Kinds of personal data this output may contain")
    context_segment_ids: list[SegmentId] = Field(default_factory=list, max_length=200)
    agent: Name | None = None

    @model_validator(mode="after")
    def _kinds(self) -> OutputIn:
        if bad := sorted(set(self.allowed_kinds) - PII_KINDS):
            raise ValueError(f"Only personal data kinds can be allowed. Not possible: {', '.join(bad)[:200]}")
        return self


class OutputOut(DecisionOut):
    safe_output: str = Field(description="The output with every finding replaced by a marker")
    found: dict[str, int]
    segment_id: str


class ApprovalStatus(BaseModel):
    id: str
    status: str
    expires_at: datetime


# --- Documents ----------------------------------------------------------------------------------------------


class DocumentTextIn(Strict):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300), AfterValidator(clean_text)]
    text: Text = Field(min_length=1)
    format: Literal["txt", "markdown", "html"] = "txt"
    source_uri: Annotated[str, StringConstraints(max_length=1000), AfterValidator(clean_text)] = ""
    trust_label: Literal["UNTRUSTED_DOCUMENT", "UNTRUSTED_WEB_CONTENT", "TRUSTED_INTERNAL_DATA"] = "UNTRUSTED_DOCUMENT"


class RetrieveIn(Strict):
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000), AfterValidator(clean_text)]
    limit: int = Field(5, ge=1, le=20)
    document_ids: list[str] = Field(default_factory=list, max_length=50)


# --- Dashboard ----------------------------------------------------------------------------------------------


class LoginIn(Strict):
    username: Annotated[str, StringConstraints(max_length=64)]
    password: Annotated[str, StringConstraints(max_length=200)]


class PasswordIn(Strict):
    password: Annotated[str, StringConstraints(max_length=200)]


class PasswordChangeIn(Strict):
    current_password: Annotated[str, StringConstraints(max_length=200)]
    new_password: Annotated[str, StringConstraints(max_length=200)]


class UserIn(Strict):
    username: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._\-]{2,63}$")]
    password: Annotated[str, StringConstraints(max_length=200)]
    role: Literal["viewer", "analyst", "admin"]


class UserPatch(Strict):
    role: Literal["viewer", "analyst", "admin"] | None = None
    disabled: bool | None = None


class ApplicationIn(Strict):
    name: Name
    description: Note = ""
    environment: Literal["production", "staging", "development"] = "production"


class ApplicationPatch(Strict):
    description: Note | None = None
    disabled: bool | None = None


class ApiKeyIn(Strict):
    name: Name
    scopes: list[Literal["inspect", "authorize", "output", "documents", "events:read", "assert:trusted"]] = Field(min_length=1)
    expires_in_days: int | None = Field(90, ge=1, le=730)


class AgentIn(Strict):
    application_id: str
    name: Name
    description: Note = ""


class AgentPatch(Strict):
    description: Note | None = None
    enabled: bool | None = None


class ToolIn(Strict):
    name: Annotated[str, StringConstraints(pattern=TOOL_NAME)]
    description: Note = ""
    sensitivity: RiskLevel
    side_effects: bool
    requires_approval: bool = False
    enabled: bool = True
    parameters: list[ParamSpec] = Field(default_factory=list, max_length=30)

    @model_validator(mode="after")
    def _unique(self) -> ToolIn:
        names = [p.name for p in self.parameters]
        if len(names) != len(set(names)):
            raise ValueError("Parameter names must be unique")
        return self


class GrantIn(Strict):
    agent_id: str
    tool_id: str
    limits: GrantLimits = GrantLimits()


class ReviewIn(Strict):
    verdict: Literal["CONFIRMED", "FALSE_POSITIVE"]
    note: Note = ""


class ApprovalIn(Strict):
    approve: bool
    note: Note = ""


class DocumentReviewIn(Strict):
    release: bool
    note: Note = ""


class PolicyIn(Strict):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=120), AfterValidator(clean_text)]
    description: Annotated[str, StringConstraints(max_length=1000), AfterValidator(clean_text)] = ""
    kind: Literal["ENFORCE", "EXCEPTION"] = "ENFORCE"
    scopes: list[Literal["INSPECT", "TOOL", "OUTPUT", "DOCUMENT"]] = Field(min_length=1, max_length=4)
    effect: Literal["ALLOW_WITH_WARNING", "REQUIRE_REVIEW", "BLOCK"]
    conditions: dict[str, Any]
    recommended_action: Note = ""
    enabled: bool = True


class PolicyUpdate(PolicyIn):
    expected_version: int = Field(description="Version you edited. Rejected if someone else saved in the meantime")
    note: Note = ""


class PolicyTestIn(Strict):
    policy: PolicyIn
    replaces: str | None = Field(None, description="ID of the policy this draft would replace")
    sample_text: Text | None = Field(None, max_length=20_000)
    sample_label: TrustLabel = TrustLabel.USER_INPUT


class RestoreIn(Strict):
    version: int = Field(ge=1)
    note: Note = ""


class ProtectedIn(Strict):
    name: Name
    text: Text = Field(min_length=8, max_length=50_000)


class LabRunIn(Strict):
    categories: list[str] = Field(default_factory=list, max_length=20)
    split: Literal["dev", "holdout", "independent"] | None = None
    use_classifier: bool = False
