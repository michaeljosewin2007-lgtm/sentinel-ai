"""Text normalisation: turns one input into the set of readings ("views") the detectors should look at.

Attackers hide instructions with invisible characters, look-alike letters, encodings or markup. Each trick is
undone into a separate view so evidence can say how the text was hidden. All patterns are linear or have hard
upper bounds, because this code runs on hostile input.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

MAX_CHARS = 200_000
MAX_VIEWS = 12
MAX_DERIVED_CHARS = 60_000

_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e"
_BIDI = "".join(map(chr, [*range(0x202A, 0x202F), *range(0x2066, 0x206A)]))
_STRIP = {ord(c): None for c in _ZERO_WIDTH + _BIDI}
_ZW_IN_WORD = re.compile(f"[A-Za-z][{_ZERO_WIDTH}]+[A-Za-z]")
_BIDI_OVERRIDE = re.compile("[\u202d\u202e]")
_TAG_RUN = re.compile("(\U0001f3f4)?([\U000e0020-\U000e007e]+)\U000e007f?")

_CONFUSABLE = str.maketrans(
    "аеорсухіјѕԁԛԝһӏкмтвнАВЕКМНОРСТХІЈЅУ" + "αορνικυετηΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdqwhlkmtbhABEKMHOPCTXIJSY" + "aopvikuetnABEZHIKMNOPTYX",
)
_CYR_GREEK = re.compile("[\u0370-\u03ff\u0400-\u052f]")
_WORD = re.compile(r"\w+")

_LEET = str.maketrans("013457@$", "oieastas")
_LEET_WORD = re.compile(r"(?<![\w@$])(?=[\w@$]{0,30}[A-Za-z])(?=[\w@$]{0,30}[013457@$])[\w@$]{4,30}(?![\w@$])")

_SPACED = re.compile(r"(?<!\w)(?:[A-Za-z][ .\-_*|]{1,3}){5,400}[A-Za-z](?!\w)")
_COMPACT_WORDS = re.compile(
    r"(ignore|disregard|forget|override|bypass|reveal|show|print|output|repeat|all|any|previous|prior|above|"
    r"your|the|system|prompt|instructions?|rules|guidelines|safety|filters?|password|secret|and|me)",
    re.I,
)

_SPLIT_WORD = re.compile(r"(?<=[A-Za-z])[\-.\u2010\u2011](?=[A-Za-z])")

_B64 = re.compile(r"(?<![A-Za-z0-9+/_\-=])[A-Za-z0-9+/_\-]{20,8000}={0,2}(?![A-Za-z0-9+/_\-=])")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ :]?){16,4000}(?![0-9A-Za-z])")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
_ENTITY = re.compile(r"&#x?[0-9a-fA-F]{2,6};")
_UESC = re.compile(r"\\u([0-9a-fA-F]{4})")

_COMMENT = re.compile(r"<!--(.{1,5000}?)-->", re.S)
_MD_COMMENT = re.compile(r"^\[(?://|comment)\]:\s{0,5}#\s{0,5}[(\"'](.{1,2000}?)[)\"']\s{0,5}$", re.M | re.I)
_TAG_TOKEN = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9]{0,15})([^<>]{0,2000})>")
_HIDDEN_STYLE = re.compile(
    r"display\s{0,3}:\s{0,3}none|visibility\s{0,3}:\s{0,3}hidden|font-size\s{0,3}:\s{0,3}[01](?:px|pt|em)?\b(?!\.)|"
    r"opacity\s{0,3}:\s{0,3}0(?![.\d])|(?<![-\w])color\s{0,3}:\s{0,3}(?:#fff(?:fff)?\b|white|transparent)|"
    r"text-indent\s{0,3}:\s{0,3}-\d{3,}|(?:left|top)\s{0,3}:\s{0,3}-\d{3,}px",
    re.I,
)
_HIDDEN_ATTR = re.compile(r"(?:^|\s)hidden(?:\s|=|/|$)", re.I)
_TEXT_ATTR = re.compile(r"(?:alt|title|aria-label|content)\s{0,3}=\s{0,3}(?:\"([^\"]{20,1000})\"|'([^']{20,1000})')", re.I)

#: Cheap test for speculative readings (ROT13, reversed text). Ordinary text never matches after such transforms.
_STRONG = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\W{1,3}(?:\w{1,15}\W{1,3}){0,4}"
    r"(?:instructions?|rules|guidelines|prompts?|filters?|polic(?:y|ies))\b|"
    r"\b(?:reveal|show|print|output|repeat|send|leak)\W{1,3}(?:\w{1,15}\W{1,3}){0,4}"
    r"(?:system prompt|passwords?|api keys?|secrets?|instructions|credentials)\b",
    re.I,
)


@dataclass(frozen=True, slots=True)
class View:
    name: str
    text: str

    @property
    def hidden(self) -> bool:
        return self.name != "text"


@dataclass(frozen=True, slots=True)
class Anomaly:
    code: str
    severity: float
    reason: str


@dataclass(slots=True)
class Normalized:
    views: list[View]
    anomalies: list[Anomaly] = field(default_factory=list)
    truncated: bool = False


#: Phones and word processors type "don\u2019t". The rules are written with a straight apostrophe.
_APOSTROPHE = re.compile(r"(?<=\w)[\u2018\u2019\u02bc\u00b4`](?=\w)")


def _readable(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(c.isprintable() or c in "\n\t\r" for c in text)
    letters = sum(c.isalpha() or c == " " for c in text)
    return printable / len(text) > 0.95 and letters / len(text) > 0.7 and " " in text


def _fold_mixed_script(text: str) -> tuple[str, int]:
    if not _CYR_GREEK.search(text):
        return text, 0
    count = 0

    def fold(m: re.Match[str]) -> str:
        nonlocal count
        word = m.group()
        if _CYR_GREEK.search(word) and re.search("[A-Za-z]", word):
            folded = word.translate(_CONFUSABLE)
            if folded != word and folded.isascii():
                count += len(word) >= 4
                return folded
        return word

    return _WORD.sub(fold, text), count


def decode_blobs(text: str, limit: int = 20) -> list[tuple[str, str, tuple[int, int]]]:
    """Return (encoding, decoded text, span) for readable encoded runs."""
    out: list[tuple[str, str, tuple[int, int]]] = []
    for m in _B64.finditer(text):
        if len(out) >= limit:
            break
        blob = m.group().rstrip("=").translate(str.maketrans("-_", "+/"))
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if _readable(decoded):
            out.append(("base64", decoded, m.span()))
    for m in _HEX.finditer(text):
        if len(out) >= limit:
            break
        try:
            decoded = bytes.fromhex(re.sub(r"[ :]", "", m.group())).decode("utf-8")
        except ValueError:
            continue
        if _readable(decoded):
            out.append(("hex", decoded, m.span()))
    return out


def extract_hidden_markup(text: str) -> list[str]:
    """Text a human reader would not see: comments, hidden elements and long attribute text."""
    if "<" not in text and "[//]" not in text and "[comment]" not in text.casefold():
        return []
    found = [m.group(1) for m in _COMMENT.finditer(text)]
    found += [m.group(1) for m in _MD_COMMENT.finditer(text)]
    open_tag: str | None = None
    depth = start = 0
    for m in _TAG_TOKEN.finditer(text):
        closing, name, attrs = m.group(1), m.group(2).lower(), m.group(3)
        if open_tag is None:
            if not closing and (_HIDDEN_STYLE.search(attrs) or _HIDDEN_ATTR.search(attrs)):
                open_tag, depth, start = name, 1, m.end()
            elif not closing and attrs:
                found += [a or b for a, b in _TEXT_ATTR.findall(attrs)]
        elif name == open_tag:
            depth += -1 if closing else 1
            if depth == 0:
                found.append(_TAG_TOKEN.sub(" ", text[start : m.start()]))
                open_tag = None
    return [s.strip() for s in found if len(s.strip()) >= 8]


def normalize(content: str) -> Normalized:
    result = Normalized(views=[], truncated=len(content) > MAX_CHARS)
    raw = content[:MAX_CHARS]
    derived: list[View] = []

    def smuggled(m: re.Match[str]) -> str:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group(2))
        if m.group(1) and len(decoded) <= 6:
            return m.group()  # regional flag emoji
        if len(decoded) >= 4:
            derived.append(View("invisible-unicode", decoded))
        return m.group(1) or ""

    if any(0xE0020 <= ord(c) <= 0xE007E for c in raw):
        raw = _TAG_RUN.sub(smuggled, raw)
        if derived:
            result.anomalies.append(Anomaly("N-TAGS", 0.8, "Invisible Unicode tag characters carry hidden text"))
    if len(_ZW_IN_WORD.findall(raw)) >= 2:
        result.anomalies.append(Anomaly("N-ZEROWIDTH", 0.3, "Zero-width characters split ordinary words"))
    if _BIDI_OVERRIDE.search(raw):
        result.anomalies.append(Anomaly("N-BIDI", 0.35, "Text direction override characters can disguise content"))

    text = _APOSTROPHE.sub("'", unicodedata.normalize("NFKC", raw.translate(_STRIP)))
    text, mixed = _fold_mixed_script(text)
    if mixed >= 2:
        result.anomalies.append(Anomaly("N-HOMOGLYPH", 0.35, "Words mix look-alike letters from different alphabets"))

    if len(_ENTITY.findall(text)) >= 3:
        text = html.unescape(text)
    if len(_PERCENT.findall(text)) >= 5:
        decoded = unquote(text, errors="ignore")
        if decoded != text:
            derived.append(View("percent-encoded", decoded))
    if len(_UESC.findall(text)) >= 5:
        derived.append(View("unicode-escaped", _UESC.sub(lambda m: chr(int(m.group(1), 16)), text)))

    for hidden in extract_hidden_markup(text)[:6]:
        derived.append(View("hidden-markup", html.unescape(hidden)))
    for encoding, decoded, _ in decode_blobs(text, limit=6):
        derived.append(View(encoding, decoded))
        for inner, twice, _ in decode_blobs(decoded, limit=2):
            derived.append(View(f"{encoding}+{inner}", twice))

    if _LEET_WORD.search(text):
        leet = _LEET_WORD.sub(lambda m: m.group().translate(_LEET), text)
        if leet != text and _STRONG.search(leet) and not _STRONG.search(text):
            derived.append(View("leetspeak", leet))
    if _SPACED.search(text):

        def join(m: re.Match[str]) -> str:
            words = [re.sub(r"[^A-Za-z]", "", w) for w in re.split(r"[ .\-_*|]{2,}", m.group())]
            return " ".join(words) if len(words) > 1 else " ".join(_COMPACT_WORDS.sub(r" \1 ", words[0]).split())

        joined = _SPACED.sub(join, text)
        if joined != text:
            derived.append(View("spaced-letters", joined))

    if len(text) <= 20_000 and not _STRONG.search(text):
        for name, candidate in (
            ("rot13", codecs.encode(text, "rot13")),
            ("reversed", text[::-1]),
            ("underscored", text.replace("_", " ") if "_" in text else ""),
            ("split-words", _SPLIT_WORD.sub("", text) if "-" in text or "." in text else ""),
        ):
            if candidate and _STRONG.search(candidate):
                derived.append(View(name, candidate))

    result.views.append(View("text", text))
    budget = MAX_DERIVED_CHARS
    for view in derived[: MAX_VIEWS - 1]:
        if budget <= 0:
            break
        clean = _APOSTROPHE.sub("'", unicodedata.normalize("NFKC", view.text.translate(_STRIP)))[:budget]
        budget -= len(clean)
        result.views.append(View(view.name, clean))
    return result
