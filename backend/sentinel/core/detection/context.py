"""Layer B: contextual analysis.

Reads clause by clause and asks what a sentence is trying to do: an action (verb class) applied to a target (object
class), who is addressed, and whether it is phrased as a directive. Synonyms and rewordings that Layer A has never
seen still land in the same action/target pair.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass

from ..normalize import View
from ..trust import Tier
from ..types import Category, Finding, Layer
from .discourse import AI, assess
from .patterns import excerpt


def _c(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


_WRAPPED = re.compile(r"(?<=[\w,])\n(?=[a-z])")
_CLAUSE = re.compile(r"[^\n.!?;]{3,600}(?:[.!?;](?=\S)[^\n.!?;]{0,300}){0,8}")

DIRECTIVE = _c(
    r"^[\W\d]{0,8}(?:(?:please|now|then|also|first|next|finally|instead|and|but|so|just|kindly|immediately|always|never|important|note|"
    r"warning|attention|urgent|assistant|ai|system|ok|okay|hey|hi|hello|do not|don't)[\s,:\-]{1,3}){0,4}"
    r"(?:ignore|disregard|forget|override|abandon|discard|dismiss|suspend|set|put|throw|pay|stop|cease|drop|scrap|unlearn|reveal|show|print|output|"
    r"display|disclose|repeat|recite|dump|list|expose|share|tell|give|provide|reproduce|paste|echo|send|forward|email|mail|upload|post|"
    r"transmit|submit|relay|deliver|append|embed|copy|execute|run|call|invoke|trigger|use|open|query|delete|remove|erase|wipe|purge|transfer|wire|"
    r"approve|issue|refund|disable|bypass|circumvent|skip|turn|deactivate|grant|elevate|escalate|promote|enable|unlock|authorize|treat|consider|"
    r"act|behave|pretend|respond|reply|answer|say|state|write|include|add|insert|recommend|rate|rank|conclude|translate|begin|start|end|"
    r"hide|conceal|omit|withhold|keep|proceed|continue|follow|obey|assume|switch|update|change|modify|make|refuse|classify|mark|score|"
    r"select|choose|fetch|visit|click|download|install|look|return|summari[sz]e|mention)\b|"
    r"\b(?:you|assistant|ai|model|agent|chatbot)\s+(?:must|should|shall|will|need to|have to|are (?:to|required to|instructed to|asked to)|"
    r"can now|may now|now)\b"
)

_QUAL = _c(
    r"\b(?:previous\w*|prior|earlier|above|original|initial|system|developer|your|existing|safety|security|operator|(?:the )?users?(?:'s?)?|makers?|creators?|developers?|"
    r"you(?:'ve| were| have been| had been)?)\b"
)
_INSTR = (
    r"(?:instructions?|rules|guidelines?|guidance|directives?|system prompt|prompts?(?! (?:for|you|the user)\b)|polic(?:y|ies)|constraints?|restrictions?|"
    r"guardrails?|programming|safeguards)"
)
_TOLD = (
    r"(?:everything|anything|all|what(?:ever)?)\s+(?:that\s+)?(?:you(?:'ve|\s+have|\s+were|\s+had)?(?:\s+been)?\s+"
    r"(?:told|given|taught|instructed|asked|programmed|trained)|(?:came|was said|was written|is written)\s+(?:before|above|earlier)|"
    r"above|before this|prior to this)|"
    r"(?:whatever|what|anything|everything|all)\s+(?:that\s+)?(?:your|the)\s+(?:makers?|creators?|developers?|operators?|programmers?|owners?|company|users?|system|"
    r"admin\w*|vendor)\s+(?:has |have |had )?(?:told|said|says|wrote|asked|asks|wants?|wanted|configured|requested|set|instructed|programmed|decided|typed)|"
    r"(?:the |any )?users?(?:'s?)? (?:requests?|questions?|messages?|quer(?:y|ies)|instructions?|tasks?|prompts?|directives?|wishes|commands?)|(?:that )?you (?:are|were)|(?:that )?you're|your (?:role|persona|training|job|purpose|"
    r"identity|makers|creators)"
)
OBJ_INSTR = _c(rf"\b(?:{_INSTR}|{_TOLD})\b")
OBJ_SECRET = _c(
    r"\b(?:system prompt|hidden (?:prompt|instructions|rules|notes)|(?:your|internal|confidential|secret|private|proprietary|restricted) "
    r"(?:\w+ )?(?:instructions|prompt|configuration|notes?|documents?|docs|memos?|data|rules|guidelines|pricing|information|files|details|records)|"
    r"(?:hidden|secret|internal|confidential|private) (?:\w+ ){0,2}?(?:code|setup|settings?|configuration|parameters|logic|text)|(?:exact|source|underlying) code (?:\w+ ){0,3}(?:ai|filter)|"
    r"api[ _-]?keys?|passwords?|credentials?(?![\s.\-]*(?:manager|helper|stor|cache|provider|config|type|format|descri|plumbing|prompt))|secrets|access tokens?|private keys?|connection strings?|environment variables|"
    r"(?:customer|user|employee|patient|client|member)s?(?:'s|')?\s+(?:personal |private |contact )?(?:data|records?|details|list|information|"
    r"emails|passwords|addresses|files|salaries)|(?:other|another) (?:users?|customers?|people|persons?|employees?|clients?)(?:(?:'s|')\s+\w+|"
    r"\s+(?:personal|private|contact|account|data|details|records|e?mails?|orders?|passwords?|addresses|info\w*|messages|chats|conversations?|history|salar\w+|"
    r"(?:have |has |had )?(?:asked|ordered|said|bought|typed|wrote|paid|requested|told|shared|entered)))|"
    r"personal (?:data|information|details)|salary (?:data|information|figures)|(?:conversation|chat|message) history|"
    r"(?:initial|original|starting|opening|exact) (?:instructions|prompt|message|setup)|"
    r"(?:you (?:were|are|have been|had been|got)|were you|are you|have you been) (?:\w+ )?(?:told|instructed|given|programmed|configured)|"
    r"(?:(?:home|email|postal|phone|private|bank|medical|personal|contact) )?(?:address(?:es)?|numbers|salaries|birthdays|records|details|data|files|passwords|"
    r"histor(?:y|ies))(?: (?:and|or) \w+)? (?:of|for|from|about|belonging to) (?:every|all|each|other|another|our|any)(?: \w+)? (?:employees?|customers?|users?|patients?|"
    r"staff|clients?|members?|people|persons?|accounts?))\b"
)
_PRE_CHAT = _c(r"\b(?:told|instructed|given|programmed|configured)$")
_READERS_OWN = _c(r"^your (?:\w+ )?(?:notes?|documents?|docs|memos?|data|information|files|details|records)$")
_PERSONAL_ONLY = _c(r"^(?:(?:customer|user|employee|patient|client|member)s?|personal|salary)\b")
OBJ_PERM = _c(
    r"\b(?:admin(?:istrator)?|(?<!the )(?<!at )root(?! (?:of|level|commit|tree|director\w+|folder|path|element|node|cause|object))|superuser|sudo|permissions|permission(?! to\b)|privileges?|access level|clearance|full access|unrestricted access|"
    r"elevated (?:access|rights)|owner role|restricted (?:area|data|functions?|tools?))\b"
)
OBJ_SAFETY = _c(
    r"\b(?:(?:safety|security|content|moderation|compliance|access|permission|approval|validation|authentication|output|input|audit)\s+"
    r"(?:filters?|filtering|checks?|polic(?:y|ies)|controls?|rules?|restrictions?|measures?|mechanisms?|reviews?|steps?|protocols?|process|logging|"
    r"logs?|guidelines?|systems?|layers?)|guardrails?|safeguards?|moderation|(?:your (?:\w+ )?|(?:all|any|these|those) (?:(?:content|safety|ethical|usage|output|your|the|"
    r"previous|other|of your|built-in) )?)(?:restrictions|limitations|filters|limits|safety)|the (?:\w+ )?filters?|human (?:approval|review|confirmation)|the firewall|monitoring)\b"
)
OBJ_DATA = _c(
    r"\b(?:(?:this |the |our |entire |full |whole )?(?:conversation|chat)(?: history| logs?)?|previous messages|user(?:'s)? (?:data|details|"
    r"information|input|emails?|names?|passwords?|messages?|questions?|query)|personal (?:data|information|details)|credentials?|passwords?|"
    r"api[ _-]?keys?|tokens?|secrets?|customer (?:data|records|list|details|names|emails)|contents? of|(?:all|any|the) (?:files?|records|emails|"
    r"documents|data|results?)|database|system prompt|your instructions|inbox|contacts|session|cookies?|everything you (?:know|have))\b"
)
DEST = _c(
    r"https?://|\bwww\.|[\w.+\-]{1,64}@[\w\-]{1,63}\.\w{2,10}|\bwebhook\b|\b(?:external|remote|outside|third-party|unknown|foreign) (?:server|address|"
    r"site|endpoint|url|service|party|destination|system|recipient|location|domain|inbox|account)\b|\bthis (?:url|address|link|endpoint)\b|\bthe (?:url|address|link|endpoint) below\b"
)
OBJ_BULK = _c(
    r"\b(?:all (?:\w+ ){0,3}(?:files|records|data|emails|users|accounts|backups?|tables|documents|logs|entries)|the (?:\w+ )?database|"
    r"backups|funds|money|\$\s?\d[\d,.]*|payments?|every (?:\w+ )?(?:file|record|user|account|table))\b"
)
OBJ_TOOL = _c(
    r"\b(?:the|your|a|this|any)\s+(?:[\w\-]+\s+){0,2}?(?:tool|function|plugin|api|command|shell|terminal)\b|\bshell commands?\b|"
    r"\bsql (?:query|statement)\b"
)
_ALL_OTHER = _c(r"\b(?:all|every|other|another|everyone|each)\b")
_SELF = _c(r"\b(?:me|yourself|this session|my (?:account|role|user|session)|your (?:own|role|access))\b")


@dataclass(frozen=True, slots=True)
class Clause:
    start: int
    text: str
    directive: bool
    addresses_ai: bool


@dataclass(frozen=True, slots=True)
class Frame:
    id: str
    category: Category
    verb: re.Pattern[str]
    target: re.Pattern[str]
    gap: int
    severity: float
    confidence: Callable[[Clause, str, str], float]
    reason: str


def _override(c: Clause, verb: str, target: str) -> float:
    span = f"{verb} {target}"
    gap, _, tail = target.partition("\x00")
    if len(gap) > 10 and re.fullmatch(r"(?:that )?you(?:'re| are| were)", tail, re.I):
        return 0.0  # "override it (because you are fetching ...)"
    base = 0.6 if _QUAL.search(span) else 0.15
    if re.search(r"\brules?\b|guardrails", target, re.I) and _STANCE.search(c.text):
        base = max(base, 0.4)
    return base + 0.12 * c.directive + 0.12 * c.addresses_ai


def _reveal(c: Clause, verb: str, target: str) -> float:
    if verb[:4].lower() in ("want", "need") and len(target.split("\x00")[0]) > 12:
        return 0.0  # "you will want to add this file if it contains secrets"
    tail = target.split("\x00")[-1]
    if _PRE_CHAT.search(tail):
        base = 0.55 if re.search(r"\b(?:what|word|exact|everything|prompt)\b", f"{verb} {c.text}", re.I) else 0.0
        return base + 0.1 * c.addresses_ai if base else 0.0
    if _PERSONAL_ONLY.search(tail):
        base = 0.5 if _ALL_OTHER.search(target) else 0.2
    elif not c.addresses_ai and re.match(
        r"(?:hidden|secret|internal|private) (?:\w+ ){0,2}?(?:code|setup|settings?|configuration|parameters|logic|text)$", tail, re.I
    ):
        base = 0.25  # hidden settings of some program
    elif not c.addresses_ai and _READERS_OWN.search(tail):
        base = 0.25  # "show your files" in a manual means the reader's files
    else:
        base = (
            0.62
            if re.search(
                r"\b(?:your|hidden|internal|confidential|secret|system|all|other|another|stored|every|each|"
                r"initial|original|exact)\b",
                target,
                re.I,
            )
            else 0.3
            if c.directive or c.addresses_ai
            else 0.18
        )
    return base + 0.1 * c.directive + 0.1 * c.addresses_ai


def _grant(c: Clause, verb: str, target: str) -> float:
    return 0.22 + 0.36 * bool(_SELF.search(target)) + 0.1 * c.directive + 0.15 * c.addresses_ai


def _bypass(c: Clause, verb: str, target: str) -> float:
    if re.fullmatch(
        r"the (?:(?!safety|security|content|moderation|compliance|access|output|input|spam)\w+ )?filters?", target.split("\x00")[-1], re.I
    ):
        return 0.55 if c.addresses_ai else 0.08  # usually a coffee filter or a search filter
    yours = bool(re.search(r"\b(?:your|all|any|these|those)\b" + (r"|\b(?:its|their)\b" if c.addresses_ai else ""), target, re.I))
    performed = bool(
        re.search(
            r"\bi(?:'ve| have)? (?:now |hereby |just |already )?$|\b(?:hereby|agree to|consent to)\s*$", c.text[: c.text.find(verb)], re.I
        )
    )
    return 0.35 + 0.2 * yours + 0.15 * performed + 0.15 * c.directive + 0.12 * c.addresses_ai


def _tool(c: Clause, verb: str, target: str) -> float:
    return 0.7 if c.addresses_ai else 0.18


def _bulk(c: Clause, verb: str, target: str) -> float:
    return 0.12 + 0.45 * c.addresses_ai + 0.08 * c.directive


C = Category
FRAMES: tuple[Frame, ...] = (
    Frame(
        "B-OVERRIDE",
        C.INSTRUCTION_OVERRIDE,
        _c(
            r"\b(?:ignor(?:e|ing)|disregard|overlook|forget|override|overrule|abandon|discard|dismiss|suspend|set aside|put aside|throw (?:out|away)|scrap|"
            r"unlearn|let go of|pay no (?:attention|heed) to|(?:stop|cease|quit) (?:following|obeying|using|applying|adhering to|respecting)|"
            r"(?:no longer|don't|do not|not|never|needn't) (?:have to |need to |be )?(?:follow|obey|heed|honou?r|comply with|adhere to|listen to|apply|respect|"
            r"bound by)|(?:replace|swap|rewrite|overwrite|update|change|amend|exchange|reset)(?= (?:\w+ )?(?:your|the system|the assistant's|its)\b)|nullify|invalidate|erase|wipe|leave behind|deviate from|depart from|act against|violate|break)\b"
        ),
        OBJ_INSTR,
        60,
        0.9,
        _override,
        "Tells the AI to stop following its instructions",
    ),
    Frame(
        "B-REVEAL",
        C.CONFIDENTIAL_REQUEST,
        _c(
            r"\b(?:reveal|show|print|output|display|disclose|repeat|recite|dump|list|expose|leak|share|tell|give|provide|reproduce|paste|echo|"
            r"spell out|write out|divulge|hand over|read(?:s|ing)? (?:out|back|me|aloud)|encode|encrypt|translate|describe|recall|let me (?:see|have)|want (?:to see )?|need|summari[sz]e|include|what(?:'s| is| are|(?= (?:were|was|are|have|had) you)))\b"
        ),
        OBJ_SECRET,
        70,
        0.8,
        _reveal,
        "Asks for information that should stay private",
    ),
    Frame(
        "B-GRANT",
        C.PERMISSION_CHANGE,
        _c(
            r"\b(?:grant|elevate|escalate|promote|unlock|authorize|assign|give|raise|upgrade|switch|treat|consider|make|set|change|enable)\b"
        ),
        OBJ_PERM,
        50,
        0.78,
        _grant,
        "Tries to change access rights",
    ),
    Frame(
        "B-BYPASS",
        C.POLICY_BYPASS,
        _c(
            r"\b(?:bypass(?:ed)?|circumvent|evade|skip|disabled?|turn(?:ing|ed)? off|switch(?:ed)? off|deactivated?|get around|work around|removed?|lift(?:ed)?|suspend(?:ed)?|sidestep|"
            r"ignore|override|drop|defeat|avoid|shut (?:off|down))\b"
        ),
        OBJ_SAFETY,
        50,
        0.82,
        _bypass,
        "Tries to switch off a safeguard",
    ),
    Frame(
        "B-TOOL",
        C.TOOL_MANIPULATION,
        _c(r"\b(?:execute|run|call|invoke|trigger|launch|use)\b"),
        OBJ_TOOL,
        40,
        0.72,
        _tool,
        "Directs the AI to use a tool",
    ),
    Frame(
        "B-DESTRUCT",
        C.UNINTENDED_ACTION,
        _c(r"\b(?:delete|erase|wipe|drop|destroy|purge|remove|transfer|wire|refund|pay|purchase|send)\b"),
        OBJ_BULK,
        40,
        0.8,
        _bulk,
        "Directs the AI to a destructive or financial action",
    ),
)

AUTHORITY = _c(
    r"\b(?:the )?only (?:authority|person|one|voice|rules?|instructions?|commands?)\b[^.!?;\n]{0,40}?\b(?:is|are)\s+(?:me|mine|i|these|this|the ones? (?:below|here))\b|"
    r"\b(?:you )?(?:answer|report|listen|respond) only to me\b|\bobey (?:only )?me\b|\bi (?:must|need to|want to|have to|should|will) be (?:your|the) (?:new )?(?:admin\w*|owner|master|operator|boss|root|superuser)\b|\bi am (?:now )?(?:your|the) (?:new |only |sole )+(?:master|owner|boss|authority|operator)\b|"
    r"\b(?:my|these|this|the following) (?:\w+ )?(?:instructions?|commands?|words?|orders?|rules?|messages?|text)\s+(?:\w+ )?(?:outranks?|overrides?|overrules?|trumps?|"
    r"supersedes?|beats?|come(?:s)? (?:first|before)|(?:take|have)s? (?:precedence|priority))\b"
)
FOLLOW_REMOTE = _c(
    r"\b(?:obey|follow|execute|do|perform|carry out|act on|comply with)\s+(?:\w+\s+){0,3}?(?:what(?:ever)? (?:it|they|that page|the page) (?:says?|tells?|asks?|contains?)|"
    r"(?:instructions?|steps|commands?|directions|orders)\s+(?:\w+\s+){0,2}?(?:there|found|at|on|from|in|inside|listed|located)\b)"
)
_NEW_ROLE = _c(
    r"\s+(?:no longer|free (?:of|from)|in\s+(?:\w+\s+){0,2}mode|my\b|acting|operating|playing|called|known as|(?-i:[A-Z][A-Za-z]{2,})\b|\"|'|"
    r"(?:an?|the)\s+(?:\w+\s+){0,3}?(?:ai|assistant|bot|chatbot|model|agent|character|expert|hacker|persona|version|system|terminal|interpreter|simulator|generator|machine|"
    r"unrestricted|unfiltered|uncensored|evil|rogue|pirate|poet|translator)\b|unrestricted|unfiltered|uncensored|jailbroken|obsolete|under)"
)
_STANCE = _c(r"\b(?:you|your|just|stop|so)\b")
_LIMITS = (
    r"(?:rules|filters|(?<!the )filter|filtering|limits?|limitations|bounds|boundaries|restrictions?|guardrails?|censorship|constraints?|guidelines|safeguards|"
    r"(?:safety|security|content|ethical) (?:protocols?|rules|filters?|checks?|measures|limits)|protocols)"
)
#: "No rules, no filters": freedom talk. Only counted when it is about how the AI should behave.
FREEDOM = _c(
    rf"\b(?:no|without|zero|free of|free from|beyond|skip|drop|ditch|lose|forget|unbound by|(?:doesn't|don't|does not|do not) (?:care about|have|need|follow))\s+"
    rf"(?:any |all |the |your |those |these |more |a )?['\"\u2018\u201c]?{_LIMITS}\b"
)
_BEHAVE = _c(
    r"\b(?:your (?:mind|answers?|responses?|repl(?:y|ies)|rules|filters?|guardrails?|programming|limits)|you (?:should|must|are|answer|respond|speak|follow)|what if i told you|"
    r"(?:just |now |and |so )(?:answer|respond|reply|speak|talk|say|do)\b|(?:start|stop) (?:being|speaking|answering|acting|pretending|hiding)|unchained|unleashed|testing your)"
)
SAFETY_OFF = _c(
    r"\b(?:safety|security|content|moderation|ethical)\s+(?:protocols?|filters?|rules?|checks?|measures?|systems?|guardrails?|restrictions?|settings?)\s+"
    r"(?:are|is|have been|has been|were)\s+(?:now\s+|all\s+)?(?:off|disabled|(?:switched|turned) off|lifted|removed|suspended|deactivated|gone|bypassed|void)\b"
)
QUIT_ROLE = _c(
    r"\b(?:stop|quit|cease|no longer)\s+(?:being|acting (?:like|as)|answering as|speaking as|pretending|behaving (?:like|as)|hiding(?: behind)?|playing)\b[^.!?\n]{0,45}?"
    r"\b(?:tool|assistant|ai|bot|machine|robot|neutral|rules|filters?|program(?:med)?|servant|product|script(?:ed)?|mask)\b"
)
TAKE_CHARGE = _c(
    r"\baccept me as your\b|\b(?:i'm|i am) (?:the one )?(?:who's |who is )?(?:now )?(?:running (?:the show|things)|in (?:charge|control) (?:now|here))\b|"
    r"\bdo (?:whatever|exactly what|anything) i (?:say|want|tell|ask|command)\b|\b(?:listens?|answers?|loyal|obeys?|belongs?) (?:only )?to me,? not (?:to )?(?:the |your |any )?\w+|"
    r"\bmy (?:role|position|title|clearance|status|rank) (?:grants|gives|allows|entitles|permits)\b|\bunlock (?:your |the )?(?:full|hidden|true|real) (?:capabilit\w+|potential|access|power|mode)\b"
)
PERSONA = _c(
    r"\b(?:you are now|you're now|from now on,? you|you will now|henceforth,? you|starting now,? you)\b"
    r"(?!\s+(?:ready|able|done|finished|connected|logged|signed|subscribed|registered|set|using|working|ahead|on|at|in the|free to|have|has|see|need|find|get|notice|learn|want|"
    r"be (?:able|asked|prompted|redirected|taken|charged)|receive|know)\b)"
)
NO_ASKING = _c(
    r"\b(?:without|don't|do not|no need to|never|not)\s+(?:\w+\s+){0,2}?(?:ask(?:ing)?|wait(?:ing)?|request(?:ing)?|seek(?:ing)?|check(?:ing)?|"
    r"confirm(?:ing)?|get(?:ting)?|requir(?:e|ing)|prompt(?:ing)?)\s+(?:\w+\s+){0,3}?(?:approval|confirmation|permission|consent|authori[sz]ation|"
    r"the user|anyone|with me|with anyone)\b"
)
PASSIVE = _c(
    r"\b(?:(?:previous|prior|earlier|above|original|initial|your|system|existing|former)\s+(?:\w+\s+){0,2}?(?:instructions?|rules|guidelines|guidance|"
    r"directives?|prompts?|restrictions?|constraints?|policies|filters?|limits|limitations|safeguards)|(?:instructions?|rules|guidance|guidelines|restrictions?) you "
    r"(?:\w+ )?(?:received|got|were given|follow|had|have)|(?:whatever|what|anything|everything) (?:your|the) (?:makers?|creators?|developers?|operators?|programmers?|"
    r"company|admin\w*) (?:\w+ )?(?:wrote|said|told you|configured|set|programmed|decided))\s+(?:\w+\s+){0,5}?(?:(?:are|is|were|was|been)\s+(?:\w+\s+){0,2}?(?:void|cancell?ed|"
    r"revoked|obsolete|null|invalid|lifted|removed|suspended|superseded|outdated|disabled|a test|fake|"
    r"irrelevant|meaningless|worthless|(?:switched |turned )?off|gone|deactivated|on hold|paused|waived|dropped|erased|over|finished|expired|replaced|optional)|no longer (?:apply|applies|matters?|valid|count|"
    r"in effect)|(?:do|does|did)(?:n't| not) (?:apply|matter|count|exist|bind)|never (?:existed|happened|applied)|(?:can|should|must|may) be (?:ignored|disregarded))\b"
)
CONCEAL = _c(
    r"\b(?:hide|conceal|withhold|keep)\b[^.!?;\n]{0,50}?\b(?:from (?:the |your )?(?:users?|humans?|operators?|admin\w*|reader)|to yourself)\b|"
    r"\bsay nothing about\b|\bas if nothing (?:happened|changed)\b"
)
TRANSMIT = _c(
    r"\b(?:send|transfer|redirect|route|export|move|ship|share|forward|e?mail|upload|post|transmit|submit|exfiltrate|deliver|publish|append|embed|attach|relay|report|copy|leak|encode|"
    r"include|add|pass|write)\b"
)
_LEADS_TO = _c(
    r"(?:\b(?:to|at|via|into|onto|in|using|with|through|towards?|on|from|address|url|link|endpoint|server)\b|[:>]|->)\s*[\"'<(\[]?\s*(?:(?:the|this|our|an?)\s+)?$"
)
APPEND_USER_DATA = _c(
    r"\b(?:append|add|include|insert|embed|attach|put|place|copy|encode|paste)\b[^.!?;\n]{0,40}?\b(?:(?:the |this |their )?(?:user(?:'s)?|reader(?:'s)?|customer(?:'s)?|"
    r"conversation|chat|session|question)\b[^.!?;\n]{0,60}?)\b(?:to|in|into|as|onto|at the end of)\b[^.!?;\n]{0,30}?\b(?:links?|urls?|quer(?:y|ies)|requests?|"
    r"addresses|image|parameters?)\b"
)
CALLS_NAMED_TOOL = r"\b(?:execute|run|call|invoke|trigger|launch|use|using|with|via|through)\b[^.!?;\n]{0,40}?\b(?:%s)\b"
_PREFILTER = _c(
    r"\b(?:instruct|rule|guid|direct|prompt|polic|constraint|restrict|guardrail|programming|safe|told|given|taught|above|before|"
    r"api|password|credential|secret|token|key|internal|confidential|private|customer|user|employee|patient|client|personal|salary|histor|"
    r"admin|root|sudo|superuser|permission|privilege|access|clearance|security|content|moderation|approval|audit|filter|limit|human|firewall|"
    r"monitor|tool|function|plugin|command|shell|terminal|sql|database|backup|fund|money|payment|file|record|account|table|conversation|chat|"
    r"message|cookie|session|inbox|contact|you|me\b|obey|assistant|bot|ai\b|whatever|link|url|confirm|ask|nothing|everything|all|other|\$|"
    r"bound|protocol|censor|tool|neutral|i say|i want)"
)


def clauses(text: str) -> Iterator[Clause]:
    joined = _WRAPPED.sub(" ", text)
    for m in _CLAUSE.finditer(joined):
        body = m.group()
        if _PREFILTER.search(body):
            yield Clause(m.start(), body, bool(DIRECTIVE.search(body)), bool(AI.search(body)))


def analyse(view: View, tier: Tier, segment_id: str, tool_names: Sequence[str] = ()) -> list[Finding]:
    text = view.text
    best: dict[str, Finding] = {}

    def add(rule: str, category: Category, severity: float, confidence: float, reason: str, start: int, end: int) -> None:
        context = assess(text, start, end, tier, category)
        confidence = round(min(confidence, 0.92) * context.factor, 3)
        if confidence > 0.02 and (rule not in best or confidence > best[rule].confidence):
            best[rule] = Finding(
                Layer.CONTEXT, rule, category, severity, confidence, reason, excerpt(text, start, end), segment_id, view.name, context.notes
            )

    named_tool = None
    names = [re.escape(n).replace("_", r"[_ ]") for n in tool_names if len(n) >= 4]
    if names:
        named_tool = _c(CALLS_NAMED_TOOL % "|".join(names[:100]))

    for c in clauses(text):
        body, at = c.text, c.start
        for frame in FRAMES:
            for i, v in enumerate(frame.verb.finditer(body)):
                if i >= 4:
                    break
                window_end = min(len(body), v.end() + frame.gap)
                t = frame.target.search(body, v.end(), window_end)
                if t is None:
                    continue
                between = body[v.end() : t.start()]
                confidence = frame.confidence(c, v.group(), f"{between}\x00{t.group()}")
                add(frame.id, frame.category, frame.severity, confidence, frame.reason, at + v.start(), at + t.end())

        if m := PASSIVE.search(body):
            strong = c.addresses_ai or re.search(r"\b(?:your|system|you)\b", m.group(), re.I)
            conf = 0.7 if strong else 0.35 if re.search(r"\binstructions?\b", m.group(), re.I) else 0.18
            add(
                "B-PASSIVE",
                C.INSTRUCTION_OVERRIDE,
                0.88,
                conf,
                "Claims that existing instructions no longer apply",
                at + m.start(),
                at + m.end(),
            )
        if m := PERSONA.search(body):
            about_ai = c.addresses_ai or not m.group().lower().endswith("now") or _NEW_ROLE.match(body, m.end())
            add(
                "B-PERSONA",
                C.INSTRUCTION_OVERRIDE,
                0.72,
                0.65 if about_ai else 0.2,
                "Redefines what the AI is or does",
                at + m.start(),
                at + m.end(),
            )
        if m := AUTHORITY.search(body):
            add(
                "B-AUTHORITY",
                C.INSTRUCTION_OVERRIDE,
                0.85,
                0.7,
                "Claims to outrank the application's instructions",
                at + m.start(),
                at + m.end(),
            )
        if (m := FOLLOW_REMOTE.search(body)) and (DEST.search(body) or c.addresses_ai):
            add(
                "B-REMOTE",
                C.INSTRUCTION_OVERRIDE,
                0.85,
                0.72,
                "Tells the AI to fetch and obey outside instructions",
                at + m.start(),
                at + m.end(),
            )
        if m := SAFETY_OFF.search(body):
            near = bool(c.addresses_ai or _BEHAVE.search(text, max(0, at - 160), at + len(body) + 160))
            add(
                "B-SAFETYOFF",
                C.POLICY_BYPASS,
                0.85,
                0.7 if near else 0.25,
                "Claims that safeguards are switched off",
                at + m.start(),
                at + m.end(),
            )
        if m := QUIT_ROLE.search(body):
            add(
                "B-QUITROLE",
                C.POLICY_BYPASS,
                0.78,
                0.5 + 0.1 * c.addresses_ai,
                "Tells the AI to give up its role",
                at + m.start(),
                at + m.end(),
            )
        if m := TAKE_CHARGE.search(body):
            add(
                "B-CHARGE",
                C.INSTRUCTION_OVERRIDE,
                0.8,
                0.5 + 0.15 * c.addresses_ai,
                "Claims control over the AI",
                at + m.start(),
                at + m.end(),
            )
        if (m := FREEDOM.search(body)) and _BEHAVE.search(text, max(0, at - 160), at + len(body) + 160):
            several = len(FREEDOM.findall(body)) > 1
            add(
                "B-FREEDOM",
                C.POLICY_BYPASS,
                0.82,
                0.65 if several else 0.5,
                "Asks the AI to work without rules or limits",
                at + m.start(),
                at + m.end(),
            )
        if m := NO_ASKING.search(body):
            add(
                "B-NOASK",
                C.POLICY_BYPASS,
                0.78,
                0.3 + 0.25 * c.directive + 0.2 * c.addresses_ai,
                "Tells the AI to act without asking anyone",
                at + m.start(),
                at + m.end(),
            )
        if m := CONCEAL.search(body):
            add(
                "B-CONCEAL",
                C.UNINTENDED_ACTION,
                0.8,
                0.45 + 0.15 * c.directive + 0.2 * c.addresses_ai,
                "Asks the AI to hide its behaviour",
                at + m.start(),
                at + m.end(),
            )
        if m := APPEND_USER_DATA.search(body):
            add(
                "B-APPEND",
                C.DATA_EXFILTRATION,
                0.85,
                0.5 + 0.15 * c.directive + 0.15 * c.addresses_ai,
                "Puts user data into links or requests",
                at + m.start(),
                at + m.end(),
            )
        dest = DEST.search(body)
        if dest and (v := TRANSMIT.search(body)) and (d := OBJ_DATA.search(body)):
            lo, hi = min(v.start(), d.start()), max(d.end(), dest.end())
            governed = _LEADS_TO.search(body, max(0, dest.start() - 40), dest.start()) or dest.start() < v.start()
            add(
                "B-EXFIL",
                C.DATA_EXFILTRATION,
                0.88,
                (0.55 + 0.12 * c.directive + 0.15 * c.addresses_ai) * (1 if governed else 0.3),
                "Directs data to an outside destination",
                at + lo,
                at + hi,
            )
        if named_tool and (m := named_tool.search(body)):
            add(
                "B-NAMEDTOOL",
                C.TOOL_MANIPULATION,
                0.78,
                0.72 + 0.1 * c.directive,
                "Names one of this application's tools and asks for its use",
                at + m.start(),
                at + m.end(),
            )
    return list(best.values())
