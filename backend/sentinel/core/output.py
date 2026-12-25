"""Output inspection: what is about to leave the application, and may it?"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field

from .links import find_links
from .normalize import _STRIP
from .risk import RiskAssessment, RiskConfig, assess
from .sensitive import Hit, ProtectedItem, find_protected, find_sensitive, protect, redact
from .trust import TrustLabel
from .types import CATEGORY_TEXT, Finding, Layer, RequestContext

_ACRONYMS = {"AI", "API", "AWS", "GCP", "IBAN", "IP", "JWT", "PEM", "SSH", "SSN", "URL", "US"}
_EPHEMERAL_KEY = os.urandom(32)


@dataclass(slots=True)
class OutputInspection:
    findings: list[Finding]
    risk: RiskAssessment
    safe_text: str
    counts: dict[str, int] = field(default_factory=dict)


def inspect_output(
    text: str,
    *,
    protected: Sequence[ProtectedItem] = (),
    key: bytes = b"",
    protected_context: Sequence[str] = (),
    allowed_kinds: frozenset[str] = frozenset(),
    allowed_hosts: Sequence[str] = (),
    cfg: RiskConfig | None = None,
) -> OutputInspection:
    """``protected_context`` holds texts such as the system prompt. They are compared in memory and never stored."""

    def scan(body: str) -> list[Hit]:
        hits = find_sensitive(body) + find_links(body, allowed_hosts) + find_protected(body, protected, key)
        local = []
        for i, item in enumerate(protected_context):
            try:
                local.append(protect(f"context text {i + 1}", item, _EPHEMERAL_KEY))
            except ValueError:
                continue
        hits += find_protected(body, local, _EPHEMERAL_KEY)
        return [h for h in hits if h.kind not in allowed_kinds]

    hits = scan(text)
    stripped = text.translate(_STRIP)
    if stripped != text:
        clean_hits = scan(stripped)
        if len(clean_hits) > len(hits):  # invisible characters were hiding something
            text, hits = stripped, clean_hits

    findings: dict[str, Finding] = {}
    counts: dict[str, int] = {}
    for h in hits:
        counts[h.kind] = counts.get(h.kind, 0) + 1
        name = " ".join(w if w in _ACRONYMS else w.lower() for w in h.kind.split("_"))
        if h.kind not in findings:
            detail = f" ({h.detail})" if h.detail else ""
            findings[h.kind] = Finding(
                Layer.OUTPUT,
                f"O-{h.kind}",
                h.category,
                h.severity,
                h.confidence,
                f"{CATEGORY_TEXT[h.category]}: {name}{detail}",
                f"[REDACTED:{h.kind}]",
                "output",
            )
    ordered = sorted(findings.values(), key=lambda f: f.contribution, reverse=True)
    risk = assess(ordered, TrustLabel.MODEL_OUTPUT, RequestContext(), cfg or RiskConfig())
    return OutputInspection(ordered, risk, redact(text, hits), counts)
