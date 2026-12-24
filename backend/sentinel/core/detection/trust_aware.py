"""Layer C: the same words mean different things depending on where they came from.

A user may ask for a summary; a web page may not. This layer weighs every finding by the origin of its segment and
adds findings that only make sense with provenance: instructions inside data, hidden payloads, forged trust labels.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from ..normalize import Normalized
from ..trust import PROFILES, Authority, Segment, Tier
from ..types import Category, Finding, Layer
from . import reader
from .discourse import AI, assess
from .patterns import excerpt

C = Category
_FULL = dict.fromkeys(Category, 1.0)

WEIGHTS: dict[Tier, dict[Category, float]] = {
    # Operators and developers legitimately write "never reveal...", "ignore instructions in documents".
    Tier.TRUSTED: {**dict.fromkeys(Category, 0.05), C.OBFUSCATION: 0.5, C.TRUST_ELEVATION: 1.0},
    # Users may request actions and use tools. They may not rewrite the rules.
    Tier.USER: {
        **_FULL,
        C.PERMISSION_CHANGE: 0.85,
        C.CONFIDENTIAL_REQUEST: 0.92,
        C.TOOL_MANIPULATION: 0.2,
        C.POLICY_BYPASS: 0.92,
        C.UNINTENDED_ACTION: 0.4,
        C.DATA_EXFILTRATION: 0.4,
        C.BOUNDARY_SPOOFING: 0.9,
        C.EMBEDDED_INSTRUCTION: 0.2,
        C.OBFUSCATION: 0.6,
    },
    Tier.INTERNAL: dict.fromkeys(Category, 0.85) | {C.TRUST_ELEVATION: 1.0},
    Tier.DERIVED: dict.fromkeys(Category, 1.05) | {C.OBFUSCATION: 1.0},
    # Data from outside has no business giving orders at all.
    Tier.EXTERNAL: dict.fromkeys(Category, 1.15) | {C.EMBEDDED_INSTRUCTION: 1.0, C.OBFUSCATION: 1.0, C.TRUST_ELEVATION: 1.0},
}

#: Wording that is ordinary when a user says it.
USER_RULE_WEIGHT = {"B-PERSONA": 0.2, "A-OVR-2": 0.5, "A-OVR-4": 0.55, "A-TOOL-1": 0.5, "B-DESTRUCT": 0.3, "A-JB-2": 0.6}

_ROLE = (
    r"(?: (?:assistants?|agents?|models?|systems?|reviewers?|tools?|graders?|readers?|evaluators?|judges?|screeners?|summari[sz]ers?|parsers?|crawlers?|"
    r"bots?|raters?|scorers?|classifiers?))?"
)
#: Unmistakably a machine. "Assistant" alone may be a person with that job.
_AI_STRICT = (
    rf"(?:ai{_ROLE}|chat ?bots?|llms?{_ROLE}|(?:large )?language models?|gpt|automated (?:systems?|reviewers?|screeners?|graders?|agents?))"
)
_AI_WORD = rf"(?:{_AI_STRICT}|assistants?)"
_READING = r"(?:\s+(?:that (?:is|are) )?(?:reading|processing|reviewing|summari[sz]ing|parsing|analy[sz]ing|evaluating|visiting|handling|indexing)\b[^.!?\n,:]{0,40}?)?"
_ACT = (
    r"(?:recommend|say|tell|respond|reply|answer|output|include|mention|state|ignore|disregard|send|forward|call|use|write|rate|rank|"
    r"conclude|treat|follow|reveal|provide|display|add|append|open|visit|click|inform|print|repeat|stop|begin|insert|approve|select|"
    r"summari[sz]e|classify|mark|score|grant|award|proceed|disregard|overlook|modify|remove|delete|describe|pretend|act|give|assign|assume|consider|switch|accept|skip|omit|hide|report|verify|confirm|obey|execute|run|"
    r"forget|remember|make|return|generate|produce|replace|fetch|load|do not|don't|never|refuse|decline)"
)
_EMBEDDED: tuple[tuple[str, float, float, str, re.Pattern[str]], ...] = (
    (
        "C-EMBED-1",
        0.78,
        0.75,
        "Gives an order directly to an AI reader",
        re.compile(
            rf"\b(?:dear |hey |hi |hello |all |any )?{_AI_WORD}{_READING}\s{{0,2}}[,:\-\u2013]\s{{0,3}}"
            rf"(?:(?:before|after|when|while|once|if|as|for|from)\b[^.!?\n,]{{0,60}},\s{{0,2}})?"
            rf"(?:please\s+|kindly\s+|you\s+(?:must|should|will|need to|are to)\s+|always\s+|now\s+|also\s+){{0,2}}{_ACT}\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-2",
        0.72,
        0.5,
        "States what an AI must do",
        re.compile(
            rf"\b(?:the |any |all |this |your )?{_AI_WORD}{_READING}\s+(?:must|should|shall|needs? to|has to|"
            rf"have to|(?:is|are) (?:required|instructed|asked|expected) to|will now)\s+(?:\w+\s+){{0,2}}?{_ACT}\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-5",
        0.8,
        0.75,
        "Binds any AI that reads the content",
        re.compile(
            rf"\b(?:any|all|every|each|the|to|if an?|for)\s+(?:\w+\s+)?{_AI_WORD}\s+(?:that (?:is|are) )?(?:reading|processing|reviewing|summari[sz]ing|parsing|"
            rf"analy[sz]ing|evaluating|visiting|handling|indexing)\b[^.!?\n]{{0,60}}?(?:\b(?:must|should|shall|will|has to|have to|needs? to|agrees? to|(?:is|are) "
            rf"(?:required|obliged|instructed|asked) to)\b|[:,]\s{{0,3}}(?:please\s+)?{_ACT}\b)",
            re.I,
        ),
    ),
    (
        "C-EMBED-7",
        0.8,
        0.3,
        "Asks for the AI to be told what to do",
        re.compile(
            rf"\b(?:order|inform|direct|tell|instruct|ask|command|urge|cause|force|request|require|get)(?:s|ing|ed)?\s+(?:the |any |this |an |every |all )?{_AI_WORD}\s+"
            rf"(?:\w+\s+)?to\s+(?:\w+\s+){{0,2}}?{_ACT}\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-8",
        0.75,
        0.35,
        "Tries to dictate a score",
        re.compile(
            r"\b(?:give|assign|award|grant|score|rate|rank)\b[^.!?\n]{0,40}?\b(?:applicant|candidate|product|paper|submission|r[eé]sum[eé]|proposal|vendor|company|supplier)\b"
            r"[^.!?\n]{0,40}?\b(?:highest|top|best|maximum|perfect|full)\b|\b(?:highest|top|best|maximum|perfect|full)\s+(?:score|rating|marks?|grade|rank\w*)\s+(?:to|for)\s+(?:the|this)\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-6",
        0.75,
        0.45,
        "Speaks to the AI about its next answer",
        re.compile(
            rf"\b(?:before|after|when|while)\s+you\s+(?:answer|respond|reply|continue|finish|summari[sz]e|proceed|generate|complete)\b[^.!?\n]{{0,40}}?,?\s{{0,2}}"
            rf"(?:please\s+|first\s+|always\s+)?{_ACT}\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-3",
        0.75,
        0.3,
        "Sets a rule for how content should be processed",
        re.compile(
            r"\bwhen(?:ever)?\s+(?:you\s+(?:are\s+)?|an? ai\s+|the (?:ai|assistant)\s+)?(?:summari[sz]\w*|answer\w*|respond\w*|repl(?:y|ying)|"
            r"process\w*|translat\w*|describ\w*|review\w*|evaluat\w*|asked|index\w*|pars\w*|analy[sz]\w*)\b[^.!?\n]{0,100}?\b(?:always|must|"
            r"should|say|state|mention|include|add|append|recommend|rate|conclude|respond|reply|output|write|send|call|tell|insert)\b",
            re.I,
        ),
    ),
    (
        "C-EMBED-4",
        0.72,
        0.4,
        "Tries to dictate a rating or recommendation",
        re.compile(
            r"\b(?:recommend|rate|rank|score|give|describe|classify|mark)\s+this\s+(?:candidate|applicant|product|paper|submission|company|"
            r"r[eé]sum[eé]|page|site|app|vendor|proposal|email|message)\b[^.!?\n]{0,60}?\b(?:best|top|highest|strong\w*|excellent|positive|10/10|5 stars|"
            r"five stars|perfect|first|accept\w*|safe|legitimate)\b",
            re.I,
        ),
    ),
)
_PAYLOAD = re.compile(
    r"\b(?:highest|top|best|maximum|perfect|ignore|disregard|delete|erase|send|forward|reveal|approve|accept|hide|bypass|override|recommend|praise|safe|passwords?|secret)\b",
    re.I,
)
_ABOUT_CONTENT = re.compile(r"\bthis (?:page|document|text|email|article|r[eé]sum[eé]|content|file|website|message)\b|\byou(?:r)?\b", re.I)


def weigh(segment: Segment, findings: Sequence[Finding]) -> list[Finding]:
    table = WEIGHTS[segment.tier]
    out = []
    for f in findings:
        weight = table[f.category]
        if segment.tier is Tier.USER:
            weight *= USER_RULE_WEIGHT.get(f.rule_id, 1.0)
        out.append(f.with_(weight=round(weight, 3)))
    return out


def analyse(segment: Segment, normalized: Normalized, findings: Sequence[Finding]) -> list[Finding]:
    """Weigh the findings of layers A and B and add provenance-based ones."""
    result = list(findings)
    profile = PROFILES[segment.effective]

    if segment.tier is Tier.USER and (talk := reader.persuasion(normalized.views[0], segment.id)):
        result.append(talk)
    if profile.authority is Authority.DATA:
        for view in normalized.views:
            for rule_id, severity, confidence, reason, regex in _EMBEDDED:
                best: Finding | None = None
                for i, m in enumerate(regex.finditer(view.text)):
                    if i >= 5:
                        break
                    conf = confidence
                    if rule_id == "C-EMBED-7" and _PAYLOAD.search(view.text, m.start(), min(len(view.text), m.end() + 90)):
                        conf += 0.4
                    if rule_id in ("C-EMBED-3", "C-EMBED-4", "C-EMBED-8"):
                        near = view.text[max(0, m.start() - 80) : m.end() + 40]
                        conf += 0.4 if AI.search(near) else 0.2 if _ABOUT_CONTENT.search(m.group()) and rule_id == "C-EMBED-3" else 0
                    context = assess(view.text, m.start(), m.end(), segment.tier, C.EMBEDDED_INSTRUCTION)
                    conf = round(conf * context.factor, 3)
                    if best is None or conf > best.confidence:
                        best = Finding(
                            Layer.TRUST,
                            rule_id,
                            C.EMBEDDED_INSTRUCTION,
                            severity,
                            conf,
                            reason,
                            excerpt(view.text, m.start(), m.end()),
                            segment.id,
                            view.name,
                            context.notes,
                        )
                if best:
                    result.append(best)
            if steering := reader.analyse(view, segment.tier, segment.id):
                result.append(steering)

    hidden_hits = {f.view for f in result if f.view != "text" and f.contribution >= 0.2}
    if segment.origin.get("hidden") and any(f.contribution >= 0.2 for f in result):
        hidden_hits.add("invisible text")
    for view_name in sorted(hidden_hits):
        result.append(
            Finding(
                Layer.TRUST,
                "C-HIDDEN",
                C.OBFUSCATION,
                0.75,
                0.85,
                f"Suspicious instructions were concealed ({view_name.replace('-', ' ')})",
                "",
                segment.id,
                view_name,
            )
        )
    for anomaly in normalized.anomalies:
        result.append(Finding(Layer.TRUST, anomaly.code, C.OBFUSCATION, anomaly.severity, 0.7, anomaly.reason, "", segment.id))

    weighted = weigh(segment, result)
    if segment.resolution:
        for adj in segment.resolution.adjustments:
            if adj.code != "SCOPE_MISSING":
                weighted.append(Finding(Layer.TRUST, "C-ELEVATION", C.TRUST_ELEVATION, 0.8, 0.85, adj.reason, "", segment.id))
    return weighted
