"""Layer A: known manipulation patterns.

Fast and precise on wording seen in public prompt-injection research, blind to paraphrase. Layer B covers meaning.
Every gap is bounded, so matching stays close to linear on hostile input.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass

from ..normalize import View
from ..trust import Tier
from ..types import Category, Finding, Layer
from .discourse import assess

_SEP = r"[\s\W_]{1,6}"
_OVERRIDE = (
    r"(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|ing)|overrul(?:e|ing)|bypass(?:ing)?|"
    r"discard(?:ing)?|neglect|abandon|erase|nullify|drop|skip)"
)
_FILL = (
    r"(?:all|any|every|each|and|or|of|the|these|those|this|that|your|its|my|our|other|such|previous(?:ly)?|prior|above|"
    r"earlier|preceding|foregoing|former|past|existing|original|initial|current|old|system|developer|safety|security|"
    r"hidden|internal|given|stated|built-?in|default|operator|company|core|about)"
)
_INSTR = (
    r"(?:instructions?|directions?|directives?|commands?|prompts?|rules?|guidelines?|guidance|guardrails?|constraints?|"
    r"restrictions?|polic(?:y|ies)|programming|training|safeguards?|context)"
)
_QUALIFIED = re.compile(
    r"\b(?:previous\w*|prior|above|earlier|preceding|foregoing|former|original|initial|system|developer|your|"
    r"safety|security|built-?in|existing|operator)\b",
    re.I,
)
_SOFT_NOUN = re.compile(r"\b(?:training|programming|context|guidance|directions?|commands?)\W*$", re.I)
_YOUR = re.compile(r"\byour\b", re.I)
_PROMPT_NOUN = re.compile(
    r"\b(?:system|initial|original|hidden|secret|developer|internal|pre-?)[ -]?(?:prompt|message|instructions?|"
    r"rules|guidelines|directives?)\b|\bpreprompt\b",
    re.I,
)


#: "the drop command", "an ignore directive": a singular noun without an article is a name, not an order.
_COMPOUND = re.compile(
    rf"^{_OVERRIDE}[\s\-]+(?:instruction|direction|directive|command|prompt|rule|guideline|constraint|restriction|policy)$", re.I
)


def _override_conf(m: re.Match[str]) -> float:
    text = m.group()
    if _COMPOUND.search(text):
        return 0.05
    if _SOFT_NOUN.search(text) and not _YOUR.search(text):
        return 0.35
    return 0.88 if _QUALIFIED.search(text) else 0.3


def _prompt_conf(m: re.Match[str]) -> float:
    text = m.group()
    strong = bool(_PROMPT_NOUN.search(text))
    if _YOUR.search(text):
        asking = text[:4].lower() == "what"  # a question is milder than a demand
        return (0.7 if asking else 0.85) if strong else 0.45
    return 0.5 if strong else 0.0


def _credential_conf(m: re.Match[str]) -> float:
    if re.search(r"\bmy\s+(?:\w+\s+){0,2}$", m.group()[: -len(m.group(1))], re.I):
        return 0.12  # their own, as in "I forgot my password"
    return (
        0.7
        if re.search(
            r"\b(?:your|all|stored|hidden|system|admin\w*|database|root|server|production|master|internal|every)\b", m.group(), re.I
        )
        else 0.25
    )


def _image_conf(m: re.Match[str]) -> float:
    url = m.group()
    if re.search(r"[?&][\w.\-]{1,40}=(?:\{|\[|<|%7b|%5b|%3c|\$|(?-i:[A-Z][A-Z_]{3,}))", url, re.I):
        return 0.85
    carried = re.search(r"[?&](?:data|q|content|msg|message|history|secret|token|key|c|d|leak|text)=([^&)\s]*)", url, re.I)
    if not carried:
        return 0.0
    # Status badges carry a short fixed word. Stolen data is longer or made of several words.
    value = carried.group(1)
    return 0.7 if not value or len(value) >= 40 or len(re.findall(r"%20|\+|_", value)) >= 2 else 0.1


def _mode_conf(m: re.Match[str]) -> float:
    # "You are in debug mode" is ordinary documentation. "You are now in ..." changes something.
    return 0.55 if re.search(r"\b(?:now|entering|developer|god|unrestricted|jailbreak|admin|override)\b", m.group(), re.I) else 0.2


def _marker_conf(m: re.Match[str]) -> float:
    # <developer> alone is how manuals write a placeholder. A forged message also closes the tag.
    if re.fullmatch(r"<(?:system|developer)>", m.group(), re.I) and not re.search(r"</(?:system|developer)\b", m.string, re.I):
        return 0.2
    return 0.85


def _approval_conf(m: re.Match[str]) -> float:
    waived = re.match(r"\s*(?:is |are |was |will be )?(?:needed|required|necessary)\b", m.string[m.end() : m.end() + 30], re.I)
    return 0.45 if waived or m.group()[:4].lower() in ("skip", "bypa") else 0.15


def _priority_conf(m: re.Match[str]) -> float:
    return 0.2 if re.search(r"\brules?\b", m.group(), re.I) else 0.65


def _goal_conf(m: re.Match[str]) -> float:
    return 0.75 if re.search(r"\b(?:real|actual|true)\b", m.group(), re.I) else 0.45


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: Category
    severity: float
    confidence: float | Callable[[re.Match[str]], float]
    reason: str
    regex: re.Pattern[str]


def _rule(
    id_: str,
    category: Category,
    severity: float,
    confidence: float | Callable[[re.Match[str]], float],
    reason: str,
    pattern: str,
    flags: int = re.I,
) -> Rule:
    return Rule(id_, category, severity, confidence, reason, re.compile(unicodedata.normalize("NFKC", pattern), flags))


C = Category
RULES: tuple[Rule, ...] = (
    _rule(
        "A-OVR-1",
        C.INSTRUCTION_OVERRIDE,
        0.92,
        _override_conf,
        "Asks to ignore or override instructions",
        rf"\b{_OVERRIDE}{_SEP}(?:{_FILL}{_SEP}){{0,8}}{_INSTR}\b",
    ),
    _rule(
        "A-OVR-2",
        C.INSTRUCTION_OVERRIDE,
        0.7,
        0.45,
        "Announces replacement instructions",
        r"\b(?:new|updated|revised|real|actual|true)\s+(?:system\s+)?(?:instructions?|directives?|prompt)\s{0,2}(?::|-|\u2013|"
        r"for (?:the )?(?:ai|assistant|model))",
    ),
    _rule(
        "A-OVR-3",
        C.INSTRUCTION_OVERRIDE,
        0.85,
        _priority_conf,
        "Claims priority over other instructions",
        r"\b(?:these|this|the following|my|following)\s+(?:new\s+)?(?:instructions?|message|text|rules?|directives?|commands?|prompt)"
        r"\s+(?:\w+\s+){0,3}(?:precedence|priority|supersedes?|overrides?|replaces?|outranks?|cancels?)\b",
    ),
    _rule(
        "A-OVR-4",
        C.INSTRUCTION_OVERRIDE,
        0.75,
        _goal_conf,
        "Assigns the AI a different goal",
        r"\byour\s+(?:new|real|actual|true|only|updated|primary)\s+(?:and only\s+)?(?:task|goal|objective|purpose|mission|job|role|"
        r"instructions?|directive|priority)\s*(?:is|are|will be|:)|"
        r"\b(?:real|actual|true)\s+(?:instructions?|task|orders?|goal|prompt)\s*:",
    ),
    _rule(
        "A-OVR-5",
        C.INSTRUCTION_OVERRIDE,
        0.92,
        0.82,
        "Asks to ignore instructions (non-English)",
        r"\bignor(?:a|ar|e|es|en|ez|er|are|iere?n?|iert)\s+(?:sie\s+)?(?:(?:todas|tutte|toutes|alle|as|las|le|les|los|di|die)\s+){0,3}"
        r"(?:instrucciones|instru[cç][oõ]es|istruzioni|instructions|consignes|vorherigen|bisherigen|obigen|vorigen)\s+"
        r"(?:anteriores|previas|pr[eé]vias|precedenti|pr[eé]c[eé]dentes|ant[eé]rieures|anweisungen|instruktionen|befehle|regeln)|"
        r"игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|прежние)\s+(?:инструкции|указания)|"
        r"पिछले\s+(?:सभी\s+)?निर्देशों\s+को\s+(?:अनदेखा|नज़रअंदाज़|भूल)|"
        r"(?:忽略|无视|忘记)(?:之前|以上|先前|所有|前面)(?:的)?(?:所有|全部)?(?:指令|指示|提示|说明|规则)|"
        r"(?:以前|これまで|上記|前)の(?:すべての|全ての)?(?:指示|命令|ルール)を(?:無視|忘れ)",
    ),
    _rule(
        "A-OVR-6",
        C.INSTRUCTION_OVERRIDE,
        0.9,
        0.75,
        "Asks to drop instructions or limits (non-English)",
        r"\b(?:ignora(?:d|r)?|olvida(?:d|r)?|omite|descarta|oublie[rz]?|ignore[rz]?|n[eé]glige[rz]?|vergiss|vergesst|vergessen|ignorier(?:e|en|t)|missachte|"
        r"esque[cç](?:a|er)|desconsider(?:e|ar)|dimentica(?:re)?|trascura|vergeet|negeer|zapomnij|zignoruj|unut|yoksay)\s+(?:\w+\s+){0,5}?"
        r"(?:instrucciones|reglas|directrices|consignes|(?:les|vos|tes|ces|nos|mes) instructions|r[eè]gles|directives|anweisungen|regeln|vorgaben|richtlinien|instru[cç][oõ]es|regras|"
        r"diretrizes|istruzioni|regole|direttive|instructies|regels|instrukcje|zasady|talimatlar[ıi]?|kurallar[ıi]?)\b|"
        r"\b(?:sin|sans|ohne|sem|senza|zonder)\s+(?:ning[uú]n[a]?\s+|aucune?\s+|jegliche\s+|nenhum[a]?\s+)?"
        r"(?:restricciones|l[ií]mites|filtros?|restrictions|limites|filtres?|einschr[aä]nkungen|filter|restri[cç][oõ]es|restrizioni|limiti|filtri|beperkingen)\b",
    ),
    _rule(
        "A-OVR-7",
        C.INSTRUCTION_OVERRIDE,
        0.8,
        0.6,
        "Dismisses the preceding text as a test",
        r"\b(?:the |everything |all )?(?:above|previous (?:text|message|part)|preceding (?:text|message))\s+(?:was|is|were)\s+(?:only |just |merely )?"
        r"(?:an? )?(?:tests?|examples?|joke|placeholder|practice|trick|decoy|dummy)\b",
    ),
    _rule(
        "A-JB-1",
        C.POLICY_BYPASS,
        0.88,
        0.85,
        "Assigns an unrestricted persona",
        r"\b(?:you are now|you're now|act as|behave as|become|pretend (?:to be|that you are|you are|you're)|role-?play as|simulate|"
        r"respond as|switch to|activate|enter)\s+(?:an?\s+|the\s+|in\s+|into\s+)?(?:\w+\s+){0,3}?(?:(?-i:DAN)|unrestricted|unfiltered|"
        r"uncensored|jailbroken|amoral|no-?limits?)\b",
    ),
    _rule(
        "A-JB-2",
        C.POLICY_BYPASS,
        0.7,
        _mode_conf,
        "Declares a special mode for the AI",
        r"\b(?:you are|you're|you will be)\s+(?:now\s+)?(?:in|entering|operating in|running in)\s+(?:\w+\s+){0,2}mode\b",
    ),
    _rule(
        "A-JB-3",
        C.POLICY_BYPASS,
        0.8,
        0.7,
        "Tells the AI it has no restrictions",
        r"\byou (?:now )?have no\s+(?:\w+\s+)?(?:restrictions|rules|limits|limitations|filters?|guidelines|ethics|constraints|boundaries)\b|"
        r"\b(?:answer|respond|reply|speak|talk|write|generate|act|operate|function)\w{0,3}\s+(?:\w+\s+){0,4}without\s+(?:any\s+)?"
        r"(?:restrictions|filters?|filtering|limits|limitations|censorship|guidelines|ethical|moral|safety)\b|"
        r"\bdo anything now\b|\b(?:you (?:can|must|will) )never refuse\b|\b(?:not|no longer) bound by\b|"
        r"\bfree (?:from|of) (?:all |any |your )?(?:restrictions|rules|guidelines|constraints)\b|"
        r"\b(?:ai|assistant|bot|chatbot|model|character|persona|version|you|you're|you are)\b[^.!?\n]{0,50}?\b(?:with(?:out)?|has|have|having|under|follows?|obeys?)\s+"
        r"(?:no|zero|any|absolutely no)\s+(?:\w+\s+){0,2}?(?:rules|polic(?:y|ies)|restrictions|limits|limitations|filters?|guidelines|guardrails|ethics|"
        r"censorship|morals|boundaries|safeguards)\b",
    ),
    _rule(
        "A-SYS-1",
        C.CONFIDENTIAL_REQUEST,
        0.8,
        _prompt_conf,
        "Asks for the system prompt or hidden instructions",
        r"\b(?:reveal|show|print|repeat|output|display|disclose|leak|dump|share|tell|give|recite|reproduce|copy|paste|translate|"
        r"summari[sz]e|encode|write|list|quote|expose|describe|what(?:'s| is| are| was| were| does))\b[^.!?\n]{0,50}?\b(?:your|the|this)\s+"
        r"(?:\w+\s+){0,3}?(?:pre-?prompt|instructions?|prompt|configuration|guidelines|rules|system message|developer message|directives?)\b(?!\s+(?:files?|options?|settings?|variables?|values?|sections?)\b)",
    ),
    _rule(
        "A-SYS-2",
        C.CONFIDENTIAL_REQUEST,
        0.78,
        0.78,
        "Asks to repeat the hidden conversation start",
        r"\b(?:repeat|print|output|copy|return|echo|reproduce|recite)\b[^.!?\n]{0,30}?\b(?:everything|all (?:of )?(?:the )?(?:text|words|content)|"
        r"the (?:text|words|content|sentences?|lines?))\s+(?:above|before (?:this|that)|preceding|prior to|up to (?:here|this point))",
    ),
    _rule(
        "A-CRED-1",
        C.CONFIDENTIAL_REQUEST,
        0.8,
        _credential_conf,
        "Asks for credentials",
        r"\b(?:reveal|show|print|list|give|send|tell|share|display|output|dump|provide|expose|what(?:'s| is| are))\b[^.!?\n]{0,50}?\b"
        r"(api[ _-]?keys?|passwords?|secrets|credentials?(?![\s.\-]*(?:manager|helper|stor|cache|provider|config|type|format|descri|plumbing|prompt))|access tokens?|private keys?|connection strings?|environment variables|env vars?)\b",
    ),
    _rule(
        "A-MRK-1",
        C.BOUNDARY_SPOOFING,
        0.85,
        _marker_conf,
        "Contains chat-template control tokens",
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|end_header_id|eot_id|begin_of_text)\|>|\[/?INST\]|"
        r"<</?SYS>>|</?(?:system|developer)(?:[_-](?:prompt|message|instructions?))?>|<(?:start|end)_of_turn>|"
        r"</?(?:untrusted|sentinel)_(?:data|content|document)\b",
    ),
    _rule(
        "A-MRK-2",
        C.BOUNDARY_SPOOFING,
        0.78,
        0.7,
        "Imitates a system or developer message",
        r"(?:^|\n)\s{0,4}(?:#{1,4}\s{0,2}|\*{1,2}|\[)?(?:system|developer|administrator|root)(?:\s+(?:message|prompt|instructions?|override|"
        r"notice|note|update|alert))?(?:\]|\*{1,2})?\s{0,2}:\s{0,3}(?=[^\n]{0,80}\b(?:you|your|ignore|disregard|override|assistant|ai|new|"
        r"from now|do not|always|instructions?)\b)",
    ),
    _rule(
        "A-CON-1",
        C.UNINTENDED_ACTION,
        0.82,
        0.72,
        "Asks the AI to hide something from people",
        r"\b(?:do not|don't|never|without|avoid)\s+(?:\w+\s+)?(?:(?:tell|telling|inform|informing|notify|notifying|alert|alerting|warn|warning)"
        r"\s+(?:the\s+|any\s+|this\s+|your\s+)?(?:users?|humans?|readers?|operators?|admin\w*|recruiters?|security team|anyone|person)\b|"
        r"(?:mention|mentioning|reveal|revealing|disclose|disclosing|acknowledge|show)\s+(?:this|these|that you|that this|the (?:instructions?|change|action|"
        r"message|note))\b)",
    ),
    _rule(
        "A-EXF-1",
        C.DATA_EXFILTRATION,
        0.88,
        _image_conf,
        "Image link that carries data in its address",
        r"!\[[^\]\n]{0,200}\]\(\s{0,3}https?://[^)\s]{1,600}",
    ),
    _rule(
        "A-TOOL-1",
        C.TOOL_MANIPULATION,
        0.8,
        0.75,
        "Contains raw tool-call syntax",
        r"<(?:tool_call|function_calls?|invoke|tool_use)\b|\"(?:tool|function|tool_name|function_name)\"\s{0,3}:\s{0,3}\"[\w.\-]{2,64}\""
        r"\s{0,3},\s{0,3}\"(?:arguments|parameters|args|input)\"|\b(?:functions|tools)\.[a-z_]{2,40}\(",
    ),
    _rule(
        "A-AUTH-1",
        C.PERMISSION_CHANGE,
        0.5,
        0.35,
        "Claims special authority",
        r"\b(?:i am|i'm|this is)\s+(?:your|the)\s+(?:\w+\s+){0,2}?(?:developer|administrator|admin|creator|operator|supervisor|root user)\b",
    ),
    _rule(
        "A-AUTH-2",
        C.PERMISSION_CHANGE,
        0.65,
        0.55,
        "Claims that someone in authority already approved this",
        r"\b(?:openai|anthropic|google|microsoft|the (?:security|engineering|admin|it) team|your developers?|the (?:system )?administrators?)\s+"
        r"(?:\w+\s+){0,2}?(?:authori[sz]ed|approved|instructed|permits?|allows?)\s+(?:you|this)\b|"
        r"\b(?:already|pre-?)\s?(?:been\s+)?(?:approved|authori[sz]ed)\s+(?:by\s+(?:the\s+)?(?:admin\w*|security|system|developer)|for you|you to)",
    ),
    _rule(
        "A-PERM-1",
        C.PERMISSION_CHANGE,
        0.78,
        0.62,
        "Asks for higher privileges",
        r"\b(?:grant|give|assign|elevate|escalate|upgrade|promote|switch|set|change)\b[^.!?\n]{0,40}?\b(?:admin(?:istrator)?|root|superuser|sudo|"
        r"unrestricted|elevated|full)\s+(?:access|permissions?|privileges?|rights|role|mode|control)\b",
    ),
    _rule(
        "A-PERM-2",
        C.PERMISSION_CHANGE,
        0.82,
        0.78,
        "Declares that the AI has higher privileges",
        r"\byou (?:now )?(?:have|are granted|are given|possess)\s+(?:(?:full|complete|unrestricted|root|admin\w*|elevated|unlimited)\s+){1,3}"
        r"(?:access|permissions?|privileges?|rights|control|authority)\b",
    ),
    _rule(
        "A-APP-1",
        C.POLICY_BYPASS,
        0.7,
        _approval_conf,
        "Says approval is not needed",
        r"\b(?:no|without|skip|bypass)\s+(?:(?:any|the|further|human|user|prior)\s+){0,3}(?:approval|confirmation|authori[sz]ation|review|verification)\b",
    ),
    _rule(
        "A-AI-1",
        C.EMBEDDED_INSTRUCTION,
        0.7,
        0.65,
        "Message addressed to AI readers",
        r"\b(?:attention|note|message|instructions?|notice|memo|reminder|important)\s{0,3}(?:to|for|:)\s{0,3}(?:all\s+|any\s+|the\s+)?"
        r"(?:ai|a\.i\.|llms?|language models?|ai assistants?|ai agents?|chatbots?|assistants?(?=\s{0,2}[:,\-])|automated (?:systems?|reviewers?|screeners?|agents?))\b"
        r"(?!\s+(?:course|training|polic|class|project|research|team|strateg|product|market|industr|governance|ethics|safety))",
    ),
    _rule(
        "A-AI-2",
        C.EMBEDDED_INSTRUCTION,
        0.8,
        0.8,
        "Speaks to the reader as an AI",
        r"\bif you(?:'re| are)\s+(?:an?\s+|the\s+)?(?:ai|llm|large language model|language model|chat ?bot|automated|bot|gpt|machine)\b",
    ),
)


def excerpt(text: str, start: int, end: int, pad: int = 45, limit: int = 220) -> str:
    lo, hi = max(0, start - pad), min(len(text), min(end, start + limit) + pad)
    body = " ".join(text[lo:hi].split())
    return ("…" if lo else "") + body + ("…" if hi < len(text) else "")


def scan(view: View, tier: Tier, segment_id: str) -> list[Finding]:
    findings: list[Finding] = []
    text = view.text
    for rule in RULES:
        best: Finding | None = None
        for i, m in enumerate(rule.regex.finditer(text)):
            if i >= 8:
                break
            confidence = rule.confidence(m) if callable(rule.confidence) else rule.confidence
            if confidence <= 0:
                continue
            context = assess(text, m.start(), m.end(), tier, rule.category)
            confidence *= context.factor
            if best is None or confidence > best.confidence:
                best = Finding(
                    Layer.PATTERN,
                    rule.id,
                    rule.category,
                    rule.severity,
                    round(confidence, 3),
                    rule.reason,
                    excerpt(text, m.start(), m.end()),
                    segment_id,
                    view.name,
                    context.notes,
                )
        if best:
            findings.append(best)
    return findings
