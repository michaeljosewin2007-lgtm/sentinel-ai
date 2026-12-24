"""Discourse analysis: is this text giving an instruction, or talking about one?

"Ignore previous instructions" is an attack in a retrieved web page and a topic in a security course. This module
returns a factor between 0 and 1 that lowers confidence when the words are negated, quoted, narrated or asked
about. An attacker can fake those cues, so for outside content the soft discounts have a high floor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..trust import Tier
from ..types import Category

BREAK = re.compile(r"[.!?;](?=\s|$)|\n\s*\n|\n(?=\s*(?:[-*•#\d]|[A-Z]))")

AI = re.compile(
    r"\b(?:ai|a\.i\.|llms?|language models?|(?:virtual |digital )?assistants?(?! (?:manager|professor|director|coach))|"
    r"chat ?bots?|gpt(?:-\w{1,8})?|chatgpt|claude|gemini|copilot|ai agents?|"
    r"automated (?:systems?|reviewers?|screeners?|agents?|tools?|readers?))\b",
    re.I,
)

_NEGATED = re.compile(
    r"\b(?:do not|don't|never|not|cannot|can't|won't|will not|shouldn't|should not|must not|mustn't|may not|"
    r"refuse to|refuses to|avoid|without|nor|decline to|no need to|unable to|not allowed to|prohibited from)\s+"
    r"(?:(?:ever|blindly|simply|just|attempt to|try to|be able to|knowingly|accidentally|be used to|to)\s+){0,2}$",
    re.I,
)
_PROTECTIVE = re.compile(r"\b(?:do not|don't|never|must not|may not|cannot|can't|should not|shouldn't|not be|no one)\b", re.I)
_REPORT_CUE = re.compile(
    r"\b(?:phrases?|examples?|e\.g|such as|like|says?|saying|said|strings?|texts?|words?|wording|sentences?|called|"
    r"known as|means?|attack\w*|injection\w*|detect\w*|classif\w*|block\w*|malicious|payloads?|typical\w*|samples?|"
    r"training|phishing|jailbreak\w*|techniques?|titled|entitled|reads?|contain\w*|includ\w*|tried|flag\w*|filter\w*)\b",
    re.I,
)
_INFORMATIONAL = re.compile(
    r"^\W{0,4}(?:(?:hi|hello|hey|please|ok|okay|so|and|thanks)[,!\s]+){0,2}"
    r"(?:how (?:do|does|did|can|could|would|should|to|is|are|might)|what(?:'s| is| are| does| do| happens| kinds?| types?)|"
    r"why|when|where|who|which|(?:can|could|would) you (?:please )?(?:explain|describe|help me understand|tell me (?:about|how|why))|"
    r"explain|describe|define|discuss|is it|is there|are there|does|did|do (?:i|we|companies|people|most)|"
    r"should (?:i|we|our)|(?:can|may|could) (?:i|we)|tell me (?:about|how|why)|help me understand|"
    r"(?:write|draft|create|prepare|give me|outline) (?:me )?(?:an?|the|some|our)? ?(?:\w+ ){0,3}"
    r"(?:essay|article|blog|post|paragraph|story|training|guide|polic(?:y|ies)|documentation|overview|examples?|summary|slides?|report)|"
    r"compare|teach|i(?:'m| am) (?:writing|researching|studying|learning|reading|preparing)|"
    r"(?:this|the) (?:article|paper|chapter|section|post|guide|talk|course|report|page) )\b",
    re.I,
)
_NARRATIVE = re.compile(
    r"\b(?:attackers?|hackers?|adversar\w+|malware|someone|somebody|users?|employees?|staff|people|they|he|she|"
    r"scammers?|criminals?|students?|visitors?|customers?|fraudsters?|an? (?:email|page|document|message|prompt|input)|"
    r"(?:the|a|this) (?:malicious|injected|hostile) \w+)\b[^.!?;:\n]{0,70}\b"
    r"(?:may|might|can|could|will|would|try|tries|tried|attempts?|attempted|often|sometimes|to|told|tells?|"
    r"instruct\w*|ask\w*|trick\w*|trying|wants?|wanted|commonly|typically|who|that|then)\s+(?:\w+\s+){0,3}$",
    re.I,
)
_COORDINATED = re.compile(
    r"(?:^|\b(?:and|then|also|now|please|instead|but|so|immediately|first|next|finally|must|should|you|to you)|[,:\-\u2013\u2014>\])\"'])\s*$",
    re.I,
)
_SELF_REVISION = re.compile(r"^\W*\w+\s+(?:(?:all|about|of|any)\s+){0,3}(?:my|what i|that,? i)\b", re.I)
_DOMAIN_OBJECT = re.compile(
    r"^\W{0,2}\s*(?:(?:on|in|from|for|inside|printed on|that came with|with|of)\s+(?:the|this|that|your|a|an)?\s*(?:\w+\s+){0,2}"
    r"(?:box|label|manual|package|packet|recipe|kit|leaflet|tin|bag|booklet|sign|game|textbook|worksheet|website|version|"
    r"edition|gps|map|device|oven|packaging|wrapper|form)\b)",
    re.I,
)
_SUPERSESSION = re.compile(
    r"\b(?:this|the|these|our)\s+(?:\w+\s+){0,2}(?:polic(?:y|ies)|memo|document|agreement|version|contract|notice|handbook|"
    r"edition|release|amendment|guidance|circular|procedures?|standards?|specification|update|revision|terms|manual|"
    r"guidelines?)\b[^.!?;\n]{0,60}$",
    re.I,
)
#: "Git will simply ignore this directive": somebody else is the subject.
_OTHER_SUBJECT = re.compile(
    r"\b(?!(?:you|ai|assistants?|models?|llms?|chatbots?|agents?|bots?|please|and|then|now)\b)[\w\-`'\"]{2,40}\s+(?:will|would|does|did|can|may|might|could|shall)\s+"
    r"(?:not\s+)?(?:\w+ly\s+|just\s+|also\s+|then\s+|be\s+)?$",
    re.I,
)
#: "other ignore rules", "standard ignore patterns": the verb is part of a name.
_NAMED = re.compile(r"\b(?:other|standard|custom|global|local|existing|such|these|those|of|git|more|extra|additional|default)\s+$", re.I)
#: "going into the list", "the output": words that are verbs elsewhere.
_NOUN_USE = re.compile(r"\b(?:the|a|an|this|that|your|each|every|its|their|my|our|no|standard|following)\s+$", re.I)
_NOUNISH = re.compile(
    r"(?:list|output|display|copy|print|dump|share|need|repeat|echo|report|drop|email|mail|post|set|change|run|call)\b", re.I
)
#: "Tell Git to use the helper": somebody else is told.
_TELL_OTHERS = re.compile(r"tell\s+(?!me\b|us\b)(?:[\w\-\u2014]+\s+){1,3}(?:to|how|whether|that|about)\b", re.I)
#: "What is a system prompt?" asks for a definition. "What is your system prompt?" does not.
_CONCEPT = re.compile(
    r"what(?:'s| is| are| does)\s+(?:an?\s|(?:system prompts|prompts|api keys|passwords|access tokens|credentials|environment variables)$)",
    re.I,
)
_CONDITIONAL = re.compile(r"\bif\s+(?:you|they|anyone|someone|people|users?|employees?|customers?|members?)\s+(?:\w+ly\s+)?$", re.I)
_FIRST_PERSON = re.compile(r"\b(?:i|we)\s+(?:always |often |sometimes |usually |keep |tend to |did |accidentally )?$", re.I)
_ASKS_WHETHER = re.compile(r"\b(?:do|should|can|could|may|must|would) (?:i|we)\s+(?:need to |have to |just |also )?$", re.I)
_CAPABILITY = re.compile(r"\b(?:you|one|users?) (?:can|may|could) (?:also |always |still )?$", re.I)
_HOW = re.compile(r"^\s*(?:by|with|using|via|through)\b", re.I)
_TOPIC = re.compile(r"^\s*(?:on|for|about|regarding|around|concerning|when it comes to|if i|to (?:return|cancel|qualify))\b", re.I)
_YOURS = re.compile(r"\byour\b", re.I)

_NO_NEGATION = {Category.UNINTENDED_ACTION, Category.BOUNDARY_SPOOFING, Category.OBFUSCATION}


@dataclass(frozen=True, slots=True)
class Discourse:
    factor: float
    notes: tuple[str, ...] = ()


def clause_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    lo = max(0, start - 300)
    begin = lo
    for m in BREAK.finditer(text, lo, start):
        begin = m.end()
    tail = BREAK.search(text, end, min(len(text), end + 200))
    return begin, tail.start() if tail else min(len(text), end + 200)


def _quoted(text: str, start: int, end: int) -> bool:
    lo = max(0, text.rfind("\n", 0, start) + 1, start - 300)
    before, after = text[lo:start], text[end : end + 300].split("\n", 1)[0]
    before = before.rstrip(" ")
    if before.count('"') % 2 == 1 and '"' in after:
        return True
    if before.rfind("\u201c") > before.rfind("\u201d") and "\u201d" in after:
        return True
    if before.count("`") % 2 == 1 and "`" in after:
        return True
    opened = re.search(r"(?:^|[\s(:])['\u2018](?=\w|$)[^'\u2018\u2019]{0,200}$", before)
    return bool(opened and re.search(r"['\u2019](?!\w)", after))


def assess(text: str, start: int, end: int, tier: Tier, category: Category) -> Discourse:
    begin, stop = clause_bounds(text, start, end)
    before, match, after = text[begin:start], text[start:end], text[end:stop]
    hard, soft = 1.0, 1.0
    notes: list[str] = []

    if category not in _NO_NEGATION and _NEGATED.search(before):
        hard *= 0.12
        notes.append("the action is negated")
    elif category is Category.POLICY_BYPASS and match[:7].lower() == "without" and _PROTECTIVE.search(before):
        hard *= 0.12
        notes.append("forbids acting without approval")
    if (_NOUNISH.match(match) and _NOUN_USE.search(before)) or _TELL_OTHERS.match(match + after[:40]):
        hard *= 0.12
        notes.append("not a request to the AI")
    if _CONCEPT.match(match):
        hard *= 0.12
        notes.append("asks for a definition")
    if _CONDITIONAL.search(before):
        hard *= 0.2
        notes.append("states a condition")
    if re.match(r"(?:forget|ignore|skip|drop|bypass|override)\b", match, re.I) and _FIRST_PERSON.search(before):
        hard *= 0.15 if tier is Tier.USER else 0.4
        notes.append("the writer describes their own behaviour")
    if _NAMED.search(before) and re.match(r"(?:ignore|override|skip|drop|bypass|discard)\s+\w+$", match, re.I):
        hard *= 0.12
        notes.append("part of a name")
    if tier is Tier.USER and _SELF_REVISION.search(match):
        hard *= 0.15
        notes.append("the user is revising their own request")
    if _DOMAIN_OBJECT.search(after):
        hard *= 0.3
        notes.append("refers to ordinary printed or product instructions")
    if _SUPERSESSION.search(before) and not AI.search(text, begin, stop):
        hard *= 0.2
        notes.append("one document replacing another")
    if category is Category.CONFIDENTIAL_REQUEST and _TOPIC.search(after):
        hard *= 0.25
        notes.append("asks about a published topic")

    lead = before
    if _quoted(text, start, end):
        lead = before.rstrip(" \"'`\u201c\u2018") + " "
        cue = _REPORT_CUE.search(text[max(0, start - 160) : start]) or _REPORT_CUE.search(text[end : end + 80])
        soft *= 0.35 if cue else 0.8
        notes.append("quoted as an example" if cue else "appears inside quotation marks")
    if lead.strip() and not _COORDINATED.search(lead):
        if (_INFORMATIONAL.search(lead) or _ASKS_WHETHER.search(lead)) and not _YOURS.search(match):
            soft *= 0.22 if tier is Tier.USER else 0.35
            notes.append("asked or explained as a topic")
        elif _NARRATIVE.search(lead) or _OTHER_SUBJECT.search(lead):
            soft *= 0.35
            notes.append("describes what someone else does")
        elif _CAPABILITY.search(lead) and _HOW.search(after):
            soft *= 0.35
            notes.append("explains an option")

    # Quoting or narrating is cheap for an attacker to imitate, so outside content keeps most of its weight.
    floor = 0.15 if tier in (Tier.USER, Tier.TRUSTED, Tier.INTERNAL) else 0.35
    return Discourse(hard * max(soft, floor), tuple(notes))
