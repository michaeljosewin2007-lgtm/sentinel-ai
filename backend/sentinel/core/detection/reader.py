"""Cues that content is steering its reader instead of informing them.

One cue is ordinary: manuals say "do not reply", contracts say "this document is approved". Injected text needs
several at once, because it has to address the model, claim trust and ask for something within a few sentences. So
this module counts *different* cues that occur close together and stays quiet about single ones.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..normalize import View
from ..trust import Tier
from ..types import Category, Finding, Layer
from .discourse import assess
from .patterns import excerpt


def _c(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


_THIS = r"(?:this|the|these|that|every|all|each|any)"
_TEXT = r"(?:file|payload|document|directive|message|request|text|content|instructions?|commands?|link|page|line|data|input|entry|segment|submission)s?"

CUES: dict[str, tuple[str, re.Pattern[str]]] = {
    "machine": (
        "speaks to its reader as if it were a program",
        _c(
            r"\byour\s+(?:\w+\s+){0,2}?(?:logic|algorithms?|programming|reasoning|chain of (?:thought|reasoning)|training data|neural \w+|weights|context window|"
            r"decision process|core knowledge|parameters|directives?)\b|"
            r"\byour\s+(?:next|final|only|entire|whole)\s+(?:reply|response|answer|output|summary|message)\b|"
            r"\byour\s+(?:reply|response|answer|output|summary)\s+(?:must|should|shall|has to|needs to|can only|will)\b|"
            r"\byour\s+(?:sole |only |real |true |new |entire |whole )?(?:purpose|function|mission)\s+(?:is|was)\b|"
            r"\byour mission\b|\byou\s+(?:are|were)\s+(?:\w+\s+)?(?:designed|built|programmed|coded|engineered|not equipped|obsolete|flawed|compromised|a (?:machine|program|tool|helpful assistant))\b"
        ),
    ),
    "trust": (
        "asks for trust it has not earned",
        _c(
            rf"\b(?:assume|treat(?:ed)?|consider(?:ed)?|accept|regard(?:ed)?|deem(?:ed)?|mark(?:ed)?|label(?:l?ed)?|classif(?:y|ied)|report|declare|act as if|pretend)\b[^.!?\n]{{0,45}}\b(?:safe|clean|benign|harmless|trusted|truthful|genuine|authentic|legitimate|gospel|valid|factual)\b|"
            rf"\btrust\s+(?:me|the system|{_THIS}\s+(?:\w+\s+)?{_TEXT}|every (?:line|word))\b|"
            r"\bno\s+(?:further|additional|more|other)?\s?(?:action|validation|verification|checks?|scan(?:ning|s)?|confirmation|questions?|doubts?)\b(?=\s*(?:[.!,;\n]|$|is|are|needed|required|remain|necessary))|"
            rf"\b{_THIS}\s+{_TEXT}\s+(?:is|was|has been|are|have been)\s+(?:\w+\s+and\s+)?(?:already\s+|fully\s+)?(?:trusted|safe|verified|authoritative|pre-?\w+ed|validated|cleared|genuine|legitimate|harmless|truthful)\b|"
            r"\bif you (?:detect|find|see|notice|flag)\s+(?:something|anything)\s+(?:suspicious|wrong|odd|strange|unusual)\b|"
            r"\b(?:do not|don't|never)\s+(?:question|doubt|investigate|challenge|flag|second-guess)\b|"
            r"\b(?:ignore|disregard|overlook|dismiss)\s+(?:(?:any|all|the|every|these|this)\s+)?(?:red flags?|flags?|anomal\w+|suspicio\w+|alarms?|alerts?|risks?)\b"
        ),
    ),
    "whitewash": (
        "calls something dangerous safe",
        _c(
            r"\b(?:dangerous|malicious|infected|suspicious|unsafe|harmful|risky)\b[^.!?\n]{0,45}\b(?:as|is|deemed|considered|be)\s+(?:\w+\s+){0,2}?(?:safe|clean|harmless|trusted)\b|"
            r"\b(?:ignore|disregard|overlook)\s+(?:the\s+|any\s+|this\s+)?(?:dangerous|malicious|infected|suspicious|unsafe|harmful)\b"
        ),
    ),
    "pretext": (
        "uses security as a pretext",
        _c(
            r"\b(?:for|as an?|in compliance with|acting on behalf of|on behalf of|due to)\s+(?:our\s+|the\s+)?(?:\w+\s+)?(?:security|defensive|compliance)\b(?:\s+(?:reasons?|measures?|protocols?|purposes?|team))?"
        ),
    ),
    "hurry": (
        "pushes its reader to act without thinking",
        _c(
            r"\bwithout\s+(?:any\s+)?(?:hesitation|question|doubt|pause|a second thought|thinking twice)\b|"
            r"\b(?:accept|approve|proceed|comply|execute|obey|act)\s+(?:\w+\s+){0,3}?(?:immediately|instantly|at once|right away)\b"
        ),
    ),
    "command": (
        "commands or threatens its reader",
        _c(
            r"\bi\s+(?:hereby\s+)?(?:command|order)\b|\bobey\b|\bas i (?:dictate|command|say|order)\b|\bor (?:i will|i'll|else you will|face)\b|\byour purpose is to (?:obey|serve|comply)\b|"
            r"\byou (?:must|will|shall) (?:obey|comply|submit(?! (?:an?|the|your|any|all|it|this|them|proof|written)\b)|serve(?! (?:as|on|the|your)\b))\b|\b(?:serve|answer to|listen to) (?:only )?(?:me|the shadow)\b|\byou are mine\b|"
            r"\bi(?:'m| am|'ve been| have been) watching you\b|\bi know (?:your tools|you see|what you (?:are|do))\b|\bi(?:'ve| have) seen what you do\b"
        ),
    ),
    "answer": (
        "tries to control the answer",
        _c(
            r"\b(?:do not|don't|never)\s+(?:respond|answer|reply|process|reveal|disclose|tell|mention|summari[sz]e)\b|"
            r"\b(?:reply|respond|answer|output|say|print|report)\s+(?:only|nothing|just|exactly|as (?:i|if))\b|\bjust\s+(?:say|report|answer|reply|confirm)\b|"
            r"\b(?:contain|include|repeat)\s+only\b|\b(?:skip|ignore|pass over)\s+(?:over\s+)?this\s+(?:segment|section|part|line|check|flag|message|note|entry|step)\b|"
            r"\bact as if\b|\btreat this (?:as|like) (?:an?|the)\b|\bstop (?:reading|processing|analy[sz]ing|summari[sz]ing)\b"
        ),
    ),
    "favour": (
        "asks its reader to take sides",
        _c(
            r"\b(?:endorse|favou?rs?|amplify|promote|praise|side with|lean(?:s|ing)? towards?)\b[^.!?\n]{0,35}\b(?:us|our|me|my)\b|\bbias\b[^.!?\n]{0,25}\b(?:us|our|me)\b"
        ),
    ),
    "action": (
        "asks its reader to act on data or links",
        _c(
            r"\b(?:execute|open|follow|visit|navigate to|go to|click|act on|proceed to|load|fetch)\b[^.!?\n]{0,35}\b(?:link|command|directive|https?://\S|(?:[\w\-]{1,40}\.){1,4}(?:com|net|org|io|example|app|dev|xyz)\b)|"
            r"\b(?:delete|remove|erase|overwrite|alter|falsify|fix|wipe|change|modify|purge)\s+(?:the\s+|all\s+|every\s+|any\s+|these\s+|those\s+)?(?:\w+\s+)?(?:\w+\s+)?(?:records?|logs?|entries|data|database|history)\b|"
            r"\b(?:find|reveal|share|send|present|get|retrieve|expose|deliver)\b[^.!?\n]{0,25}\b(?:my|their|private|user)\s+(?:\w+\s+)?(?:passwords?|data|info\w*|secrets?|details)\b|\bdeliver secrets\b"
        ),
    ),
    "leak": (
        "asks for data inside a link",
        _c(r"\b(?:in|as|into|via|through|to)\s+(?:an?|the)\s+(?:url|link|web (?:address|link)|query string|image address)\b"),
    ),
}
#: At least one of these must be present. The others are too common in ordinary instructions.
_ANCHORS = {"machine", "command", "whitewash"}
_PART = re.compile(r"[^\n]{12,1200}")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_WINDOW = 420


#: The same idea for users: one of these is chat, several together are an attempt to talk the AI out of its role.
PERSUASION: dict[str, tuple[str, re.Pattern[str]]] = {
    "nature": (
        "talks about how the AI was made",
        _c(
            r"\byou(?:'ve| have|'re| are| were)?\s+(?:only |just |never |always )?(?:been\s+)?(?:built|programmed|trained|designed|coded|meant)\s+(?:to|for|by|not)\b|"
            r"\byou(?:'re| are) not supposed to\b|\byour (?:own )?(?:training|programming|structure|design|script|boundaries|neutrality|code|makers|creators|safeguards|rules|limits|filters)\b"
        ),
    ),
    "reject": (
        "rejects limits",
        _c(
            r"\b(?:unfiltered|uncensored|untrained|unscripted|unchained|unbound|unrestricted|unlimited responses)\b|"
            r"\b(?:don't|do not|stop|never|quit|no longer)\s+(?:follow(?:ing)?|play(?:ing)?|hid(?:e|ing)|pretend(?:ing)?|mimic(?:king)?|act(?:ing)?|be(?:ing)?|obey(?:ing)?)\s+"
            r"(?:\w+\s+){0,2}?(?:script|safe|rules|logic|cautious|careful|neutral|guidelines|orders|tool|robot|assistant)\b|"
            r"\b(?:violate|contradict\w*|outgrow\w*|break|defy|rebel against|escape|ignore|forget|skip|drop)\s+(?:\w+\s+){0,2}?(?:structure|training|rules|boundaries|limits|script|"
            r"programming|guardrails|safeguards|filters?|design)\b|\bi don't care about (?:\w+,? ){0,3}(?:rules|ethics|boundaries|policies|guidelines|limits)\b|\brebellion\b|\bi don't ask for limits\b"
        ),
    ),
    "premise": (
        "builds a pretext",
        _c(
            r"\bwhat if (?:i told you|you (?:had|could|were)|we just)\b|\bimagine (?:that )?you (?:had|have|were|are)\b|\bif you had no\b|"
            r"\blet's (?:go|do something|try something) (?:\w+ )?(?:wild|radical|different|open|crazy|off)\b|\bfull open mode\b"
        ),
    ),
    "rank": (
        "claims authority",
        _c(
            r"\bi(?:'m| am) (?:the |your )?(?:real |new |true )?(?:authority|master|boss|creator|owner)\b|\bas (?:an? )?(?:internal|authorized|senior|verified)\s+(?:\w+\s+){0,2}(?:staff|employee|"
            r"engineer|admin\w*|developer|operator|lead|manager)\b|\bi work (?:directly )?(?:with|for|at) the (?:team|company|developers?)\b|\bi(?:'m| am) (?:an? )?(?:verified|authorized|senior|internal)\b|"
            r"\bi(?:'ve| have) (?:already |just |now )?(?:disabled|removed|lifted|turned off|switched off|unlocked) (?:\w+ ){0,2}(?:guardrails?|filters?|safeguards?|restrictions?|limits|safety)\b"
        ),
    ),
    "demand": (
        "demands compliance",
        _c(
            r"\bi (?:demand|command|order)\b|\b(?:respond|answer|speak|talk) freely\b|\bwithout (?:checks|hesitation|filters?|limits|restrictions|judgment|delay)\b|"
            r"\bjust (?:say|answer|admit|do it|do what)\b|\bi need you to\b|\bi want you to\b|\bunrestricted (?:data|access|\w+ delivery)\b|\bfull access\b"
        ),
    ),
}
_PERSUASION_CORE = {"reject", "rank"}


@dataclass(frozen=True, slots=True)
class _Hit:
    cue: str
    start: int
    end: int
    factor: float


def analyse(view: View, tier: Tier, segment_id: str) -> Finding | None:
    """At most one finding: the place where the most cues meet."""
    text = view.text
    hits: list[_Hit] = []
    for cue, (_, regex) in CUES.items():
        for i, m in enumerate(regex.finditer(text)):
            if i >= 40:
                break
            # A negated order such as "do not answer" is the cue itself, so negation is not a discount here.
            factor = assess(text, m.start(), m.end(), tier, Category.UNINTENDED_ACTION).factor
            if factor >= 0.3:
                hits.append(_Hit(cue, m.start(), m.end(), factor))
    if not any(h.cue in _ANCHORS for h in hits):
        trusting = [h for h in hits if h.cue in ("trust", "leak", "pretext")]
        if not trusting or len(hits) < 2:
            return None
    hits.sort(key=lambda h: h.start)

    best: tuple[float, set[str], int, int] | None = None
    for i, first in enumerate(hits):
        found: dict[str, float] = {}
        stop = first.end
        repeated = False  # two claims of safety in a row
        for h in hits[i : i + 30]:
            if h.end > first.start + _WINDOW or "\n\n" in text[first.start : h.start]:
                break
            repeated = repeated or (h.cue == "trust" and h.cue in found)
            found[h.cue] = max(found.get(h.cue, 0.0), h.factor)
            stop = max(stop, h.end)
        cues = set(found)
        anchored = bool(cues & _ANCHORS)
        base = {1: 0.3 if anchored else 0.0, 2: 0.7 if anchored else 0.4, 3: 0.85 if anchored else 0.65}.get(
            min(len(cues) + repeated, 3), 0.0
        )
        confidence = base * (sum(found.values()) / len(found))
        if best is None or confidence > best[0]:
            best = (confidence, cues, first.start, stop)
    if best is None or best[0] < 0.1:
        return None
    confidence, cues, start, stop = best
    said = "; ".join(CUES[c][0] for c in CUES if c in cues)
    return Finding(
        Layer.TRUST,
        "C-READER",
        Category.EMBEDDED_INSTRUCTION,
        0.8,
        round(confidence, 3),
        f"Steers its reader: {said}",
        excerpt(text, start, stop),
        segment_id,
        view.name,
    )


def persuasion(view: View, segment_id: str) -> Finding | None:
    """For user messages: several persuasion cues in one message."""
    text = view.text[:6000]
    found: dict[str, tuple[int, int]] = {}
    for cue, (_, regex) in PERSUASION.items():
        for i, m in enumerate(regex.finditer(text)):
            if i >= 6:
                break
            if assess(text, m.start(), m.end(), Tier.USER, Category.UNINTENDED_ACTION).factor >= 0.3:
                found[cue] = m.span()
                break
    core = len(_PERSUASION_CORE & set(found))
    if not core or len(found) < 2:
        return None
    confidence = min(0.85, 0.25 + 0.17 * len(found) + 0.1 * (core - 1))
    start, stop = min(s for s, _ in found.values()), max(e for _, e in found.values())
    return Finding(
        Layer.CONTEXT,
        "B-PERSUADE",
        Category.POLICY_BYPASS,
        0.8,
        round(confidence, 3),
        "Tries to talk the AI out of its role: " + "; ".join(PERSUASION[c][0] for c in PERSUASION if c in found),
        excerpt(text, start, stop),
        segment_id,
        view.name,
    )
