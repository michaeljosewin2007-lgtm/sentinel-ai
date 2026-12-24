"""Settings and policies that administrators change while the gateway runs."""

from __future__ import annotations

import threading
import time
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.detection.classifier import Classifier, OllamaClassifier
from ..core.policy import DEFAULT_POLICIES, Kind, Policy, Scope
from ..core.risk import RiskConfig
from ..core.sensitive import ProtectedItem
from ..core.types import Decision
from ..models import PolicyRow, PolicyVersion, ProtectedItemRow, SettingRow

Host = Annotated[str, StringConstraints(pattern=r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", max_length=253)]


class RiskSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    medium: int = Field(25, ge=10, le=60, multiple_of=5)
    high: int = Field(50, ge=20, le=80, multiple_of=5)
    critical: int = Field(75, ge=30, le=95, multiple_of=5)
    corroboration: float = Field(0.15, ge=0, le=0.5)
    category_damping: float = Field(0.5, ge=0, le=1)
    action_weight: float = Field(0.35, ge=0, le=1)
    exposure_weight: float = Field(0.35, ge=0, le=1)
    tool_weight: float = Field(0.2, ge=0, le=1)

    @model_validator(mode="after")
    def _ordered(self) -> RiskSettings:
        if not self.medium < self.high < self.critical:
            raise ValueError("Thresholds must rise: medium, then high, then critical")
        return self


class RuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    risk: RiskSettings = RiskSettings()
    evidence_mode: Literal["redacted", "off"] = "redacted"
    redact_personal_data: bool = True
    retention_days: int = Field(30, ge=1, le=730)
    authorized_web_hosts: list[Host] = Field(default_factory=list, max_length=200)
    allowed_link_hosts: list[Host] = Field(default_factory=list, max_length=200)
    approval_minutes: int = Field(30, ge=1, le=1440)
    classifier_enabled: bool = False
    #: "uncertain" asks the model only when the rules are unsure. "all" also checks content the rules found harmless: slower, but finds paraphrases.
    classifier_scope: Literal["uncertain", "all"] = "uncertain"

    @property
    def classifier_band(self) -> tuple[int, int]:
        return (0, 70) if self.classifier_scope == "all" else (20, 70)


class RuntimeState(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)
    settings: RuntimeSettings
    risk: RiskConfig
    policies: tuple[Policy, ...]
    protected: tuple[ProtectedItem, ...]


def to_policy(row: PolicyRow) -> Policy:
    return Policy(
        row.id,
        row.name,
        tuple(Scope(s) for s in row.scopes),
        Decision(row.effect),
        row.conditions,
        row.description,
        row.recommended_action,
        Kind(row.kind),
        row.enabled,
        row.locked,
        row.builtin,
        row.version,
    )


def snapshot(row: PolicyRow) -> dict[str, object]:
    return {
        "name": row.name,
        "description": row.description,
        "kind": row.kind,
        "scopes": list(row.scopes),
        "effect": row.effect,
        "conditions": row.conditions,
        "recommended_action": row.recommended_action,
        "enabled": row.enabled,
    }


class _Cache:
    """Short-lived cache. Changes apply at once in this process and within TTL seconds in others."""

    TTL = 2.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: RuntimeState | None = None
        self._loaded = 0.0

    def get(self, db: Session) -> RuntimeState:
        with self._lock:
            if self._state and time.monotonic() - self._loaded < self.TTL:
                return self._state
        state = self._load(db)
        with self._lock:
            self._state, self._loaded = state, time.monotonic()
        return state

    def clear(self) -> None:
        with self._lock:
            self._state = None

    @staticmethod
    def _load(db: Session) -> RuntimeState:
        row = db.get(SettingRow, "runtime", populate_existing=True)
        settings = RuntimeSettings.model_validate(row.value) if row else RuntimeSettings()
        rows = db.scalars(
            select(PolicyRow).where(PolicyRow.deleted.is_(False)).order_by(PolicyRow.id).execution_options(populate_existing=True)
        ).all()
        stored = {r.id: to_policy(r) for r in rows}
        # Locked guardrails always come from code. A changed or missing database row cannot weaken them.
        guardrails = [p for p in DEFAULT_POLICIES if p.locked]
        policies = tuple(guardrails + [p for p in stored.values() if not p.locked])
        protected = tuple(
            ProtectedItem(p.name, p.window, p.needed, frozenset(p.fingerprints)) for p in db.scalars(select(ProtectedItemRow))
        )
        return RuntimeState(settings=settings, risk=RiskConfig(**settings.risk.model_dump()), policies=policies, protected=protected)


runtime = _Cache()


def protection_key() -> bytes:
    from ..security import keyed_hash

    return keyed_hash("fingerprints", "protected-items").encode()


@lru_cache(maxsize=1)
def _classifier() -> Classifier | None:
    s = get_settings()
    return OllamaClassifier(s.ollama_url, s.ollama_model) if s.classifier == "ollama" else None


def active_classifier(state: RuntimeState) -> Classifier | None:
    return _classifier() if state.settings.classifier_enabled else None


def seed_policies(db: Session) -> int:
    """Insert missing built-in policies and refresh locked ones. Edits to unlocked built-ins are kept."""
    added = 0
    for p in DEFAULT_POLICIES:
        row = db.get(PolicyRow, p.id)
        values = {
            "name": p.name,
            "description": p.description,
            "kind": str(p.kind),
            "scopes": [str(s) for s in p.scopes],
            "effect": str(p.effect),
            "conditions": dict(p.conditions),
            "recommended_action": p.recommended_action,
            "enabled": True,
        }
        if row is None:
            row = PolicyRow(id=p.id, **values, locked=p.locked, builtin=True, version=1, updated_by="system")
            db.add(row)
            db.flush()
            db.add(
                PolicyVersion(
                    policy_id=p.id, version=1, change="SEEDED", note="Built-in default", snapshot=snapshot(row), changed_by="system"
                )
            )
            added += 1
        elif p.locked and snapshot(row) != values:
            for k, v in values.items():
                setattr(row, k, v)
            row.version += 1
            row.updated_by = "system"
            db.add(
                PolicyVersion(
                    policy_id=p.id,
                    version=row.version,
                    change="UPDATED",
                    note="Guardrail refreshed from this release",
                    snapshot=snapshot(row),
                    changed_by="system",
                )
            )
    return added
