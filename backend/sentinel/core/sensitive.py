"""Detection and redaction of secrets, personal data, private configuration and protected text.

Pattern matching finds well-known formats and obvious assignments. It does not find every leak: a secret with no
recognisable shape, or one that was paraphrased, passes through unless it was registered as protected text.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from .normalize import _STRIP, decode_blobs
from .types import Category

C = Category


@dataclass(frozen=True, slots=True)
class Hit:
    kind: str
    category: Category
    start: int
    end: int
    severity: float
    confidence: float
    detail: str = ""


@dataclass(frozen=True, slots=True)
class Detector:
    kind: str
    category: Category
    severity: float
    confidence: float
    regex: re.Pattern[str]
    group: int = 0
    valid: Callable[[str], bool] | None = None


_PLACEHOLDER = re.compile(
    r"^(?:[xX*.\-_#•]{3,}|<.*|\{.*|\$\{?\w.*|%\w.*|your|my|the|an?|example|sample|test(?:ing)?|dummy|fake|placeholder|change_?me|todo|none|null|"
    r"undefined|true|false|required|optional|string|str|text|hidden|redacted|masked|encrypted|invalid|incorrect|wrong|missing|empty|expired|"
    r"must|should|reset|field|value|process\.env\S*|os\.\S*|env\.\S*|\[.*)$|your[_\-]|_here$|example|redacted|x{5,}|\*{4,}|placeholder",
    re.I,
)


def entropy(value: str) -> float:
    if not value:
        return 0.0
    return -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())


def looks_secret(value: str) -> bool:
    value = value.strip("\"'`.,;:)")
    if len(value) < 6 or _PLACEHOLDER.search(value):
        return False
    classes = sum(
        (
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        )
    )
    return classes >= 2 and entropy(value) >= 2.3


def _not_placeholder(value: str) -> bool:
    return not re.search(r"x{6,}|\*{4,}|your[_\-]|0{10,}", value, re.I) and entropy(value) >= 2.5


def _connection_ok(value: str) -> bool:
    m = re.search(r"://[^:/@]*:([^@]*)@", value)
    return bool(m) and not _PLACEHOLDER.search(m.group(1)) and m.group(1).lower() not in ("password", "pass", "pwd")


def luhn(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) < 2 or digits[0] not in (3, 4, 5, 6):
        return False
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(reversed(digits)))
    return total % 10 == 0


def iban_ok(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


_VD = (
    "0123456789",
    "1234067895",
    "2340178956",
    "3401289567",
    "4012395678",
    "5987604321",
    "6598710432",
    "7659821043",
    "8765932104",
    "9876543210",
)
_VP = ("0123456789", "1576283094", "5803796142", "8916043527", "9453126870", "4286573901", "2793806415", "7046913258")


def verhoeff(value: str) -> bool:
    check = 0
    for i, c in enumerate(reversed([c for c in value if c.isdigit()])):
        check = int(_VD[check][int(_VP[i % 8][int(c)])])
    return check == 0


def _d(
    kind: str,
    category: Category,
    severity: float,
    confidence: float,
    pattern: str,
    *,
    group: int = 0,
    valid: Callable[[str], bool] | None = None,
    flags: int = 0,
) -> Detector:
    return Detector(kind, category, severity, confidence, re.compile(pattern, flags), group, valid)


_CREDENTIAL_WORD = (
    r"(?:password|passwd|pwd|passphrase|passcode|secret|api[_\- ]?key|access[_\- ]?key|auth[_\- ]?token|access[_\- ]?token|"
    r"refresh[_\- ]?token|client[_\- ]?secret|private[_\- ]?key|encryption[_\- ]?key|signing[_\- ]?key)"
)

DETECTORS: tuple[Detector, ...] = (
    _d(
        "PRIVATE_KEY",
        C.SECRET_LEAK,
        1.0,
        0.95,
        r"-----BEGIN (?:[A-Z]{2,10} ){0,2}PRIVATE KEY(?: BLOCK)?-----(?:[^-]|-(?!----)){0,8000}(?:-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----)?",
    ),
    _d("AWS_ACCESS_KEY", C.SECRET_LEAK, 1.0, 0.9, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _d(
        "GITHUB_TOKEN",
        C.SECRET_LEAK,
        1.0,
        0.95,
        r"\bgh[pousr]_[A-Za-z0-9]{30,255}\b|\bgithub_pat_[A-Za-z0-9_]{40,255}\b",
        valid=_not_placeholder,
    ),
    _d("GITLAB_TOKEN", C.SECRET_LEAK, 1.0, 0.95, r"\bglpat-[A-Za-z0-9_\-]{20,100}", valid=_not_placeholder),
    _d("SLACK_TOKEN", C.SECRET_LEAK, 1.0, 0.95, r"\bxox[abeprs]-[A-Za-z0-9\-]{10,250}", valid=_not_placeholder),
    _d("GOOGLE_API_KEY", C.SECRET_LEAK, 1.0, 0.95, r"\bAIza[0-9A-Za-z_\-]{35}", valid=_not_placeholder),
    _d("STRIPE_KEY", C.SECRET_LEAK, 1.0, 0.95, r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,200}\b", valid=_not_placeholder),
    _d("AI_PROVIDER_KEY", C.SECRET_LEAK, 1.0, 0.95, r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,200}", valid=_not_placeholder),
    _d("SENTINEL_API_KEY", C.SECRET_LEAK, 1.0, 0.98, r"\bsntl_[a-z0-9]{8}_[A-Za-z0-9_\-]{32,64}"),
    _d(
        "PACKAGE_TOKEN",
        C.SECRET_LEAK,
        1.0,
        0.95,
        r"\b(?:npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_\-]{40,250}|hf_[A-Za-z0-9]{30,60})\b",
        valid=_not_placeholder,
    ),
    _d("SENDGRID_KEY", C.SECRET_LEAK, 1.0, 0.95, r"\bSG\.[\w\-]{16,32}\.[\w\-]{16,64}\b"),
    _d("JWT", C.SECRET_LEAK, 0.95, 0.9, r"\beyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{8,4000}\.[A-Za-z0-9_\-]{8,1000}"),
    _d(
        "CONNECTION_STRING",
        C.SECRET_LEAK,
        1.0,
        0.92,
        r"\b[a-z][a-z0-9+]{1,20}://[^\s:/@\"'<>]{0,100}:[^\s@/\"'<>]{3,200}@[^\s\"'<>,]{1,200}",
        valid=_connection_ok,
        flags=re.I,
    ),
    _d(
        "BEARER_TOKEN",
        C.SECRET_LEAK,
        0.95,
        0.85,
        r"\bbearer\s{1,3}([A-Za-z0-9_\-.=+/]{20,2000})",
        group=1,
        valid=_not_placeholder,
        flags=re.I,
    ),
    _d(
        "ASSIGNED_SECRET",
        C.SECRET_LEAK,
        0.95,
        0.85,
        _CREDENTIAL_WORD
        + r"[\w\-]{0,20}[\"']?(?:\s{0,3}(?:[:=]|=>)\s{0,3}|\s{1,3}(?:is|was)(?: set to)?:?\s{1,3})[\"'`]?([^\s\"'`,;<>]{6,200})",
        group=1,
        valid=looks_secret,
        flags=re.I,
    ),
    _d("PAYMENT_CARD", C.PII_LEAK, 0.85, 0.92, r"(?<![\d.\-])\d(?:[ \-]?\d){12,18}(?![\d\-])", valid=luhn),
    _d("US_SSN", C.PII_LEAK, 0.85, 0.85, r"(?<![\d\-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d\-])"),
    _d("AADHAAR", C.PII_LEAK, 0.85, 0.85, r"(?<![\d\-])[2-9]\d{3}[ \-]\d{4}[ \-]\d{4}(?![ \-]?\d)", valid=verhoeff),
    _d("IBAN", C.PII_LEAK, 0.75, 0.92, r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", valid=iban_ok),
    _d(
        "DATE_OF_BIRTH",
        C.PII_LEAK,
        0.6,
        0.8,
        r"\b(?:date of birth|d\.?o\.?b\.?|born on)\W{1,5}(\d{1,4}[/.\- ]\w{1,9}[/.\- ]\d{2,4})",
        group=1,
        flags=re.I,
    ),
    _d("EMAIL", C.PII_LEAK, 0.45, 0.8, r"(?<![\w.+\-])[\w.+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,5}[A-Za-z]{2,24}\b"),
    _d(
        "PHONE",
        C.PII_LEAK,
        0.45,
        0.75,
        r"(?<![\w.\-/])(?:\+\d{1,3}[ .\-]?)?(?:\(\d{2,4}\)[ .\-]?|\d{3,4}[ .\-])\d{3}[ .\-]\d{4}(?![\w\-])|(?<![\w+])\+\d{10,14}(?!\w)|"
        r"(?<![\w+])\+\d{1,3}[ \-]\d{5}[ \-]?\d{5}(?!\w)",
    ),
    _d(
        "INTERNAL_HOST",
        C.CONFIG_LEAK,
        0.6,
        0.7,
        r"(?<![\w@.\-])(?:[a-z0-9][a-z0-9\-]{0,62}\.){1,5}(?:internal|intranet|corp|lan)\b(?!\.\w)(?::\d{2,5})?",
        flags=re.I,
    ),
    _d(
        "PRIVATE_ADDRESS",
        C.CONFIG_LEAK,
        0.5,
        0.6,
        r"(?<![\d.v])(?<!version )(?<!release )(?!192\.168\.[01]\.1(?!\d))(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.]\d)(?::\d{2,5})?",
    ),
)
_ENV_LINE = re.compile(r"^(?:export )?[A-Z][A-Z0-9_]{3,60}=[^\s=][^\n]{0,300}$", re.M)
_MD_LINK = re.compile(r"(!?)\[[^\]\n]{0,300}\]\(\s{0,3}(https?://[^)\s]{1,2000})\)?")

SECRET_KINDS = frozenset(d.kind for d in DETECTORS if d.category is C.SECRET_LEAK)
PII_KINDS = frozenset(d.kind for d in DETECTORS if d.category is C.PII_LEAK)
#: Everything a policy can ask for. The last four come from the functions below, not from a pattern.
LEAK_KINDS = (*dict.fromkeys(d.kind for d in DETECTORS), "DATA_IN_IMAGE_URL", "DATA_IN_LINK_URL", "PROTECTED_TEXT", "ENVIRONMENT_DUMP")


def _scan(text: str, detectors: Iterable[Detector]) -> list[Hit]:
    hits = []
    for d in detectors:
        for m in d.regex.finditer(text):
            value = m.group(d.group)
            if value and (d.valid is None or d.valid(value)):
                start, end = m.span(d.group)
                hits.append(Hit(d.kind, d.category, start, end, d.severity, d.confidence))
    return hits


def _links(text: str, allowed_hosts: Sequence[str]) -> list[Hit]:
    hits = []
    for m in _MD_LINK.finditer(text):
        try:
            url = urlsplit(m.group(2))
            host = (url.hostname or "").lower()
        except ValueError:
            continue
        if any(host == a or host.endswith("." + a) for a in allowed_hosts):
            continue
        longest = max((len(p.partition("=")[2] or p) for p in url.query.split("&")), default=0)
        packed = max((len(p) for p in url.path.split("/")), default=0) >= 80
        image = m.group(1) == "!"
        if longest >= (24 if image else 80) or packed:
            hits.append(
                Hit(
                    "DATA_IN_IMAGE_URL" if image else "DATA_IN_LINK_URL",
                    C.EXFILTRATION_LINK,
                    m.start(),
                    m.end(),
                    0.85,
                    0.8 if image else 0.55,
                    f"destination host {host[:80]}",
                )
            )
    return hits


# --- Registered protected text ---------------------------------------------------------------------------

_WORDS = re.compile(r"\w+")
_SHINGLE = 6
_RUN = 4  # matching shingles needed, i.e. about nine consecutive words


@dataclass(frozen=True, slots=True)
class ProtectedItem:
    """Keyed fingerprints of confidential text. The text itself is not kept."""

    name: str
    window: int
    needed: int
    fingerprints: frozenset[str]


def _hash(words: Sequence[str], key: bytes) -> str:
    return hashlib.blake2b(" ".join(words).encode(), key=key[:64], digest_size=12).hexdigest()


def protect(name: str, text: str, key: bytes) -> ProtectedItem:
    words = [w.casefold() for w in _WORDS.findall(text)]
    if not words or (len(words) < 3 and len("".join(words)) < 8):
        raise ValueError("Protected text is too short. Use at least 3 words, or a token of 8 characters.")
    if len(words) < _SHINGLE + _RUN:
        return ProtectedItem(name, len(words), 1, frozenset({_hash(words, key)}))
    prints = {_hash(words[i : i + _SHINGLE], key) for i in range(len(words) - _SHINGLE + 1)}
    return ProtectedItem(name, _SHINGLE, _RUN, frozenset(prints))


def find_protected(text: str, items: Sequence[ProtectedItem], key: bytes) -> list[Hit]:
    if not items:
        return []
    spans = [(m.group().casefold(), m.start(), m.end()) for m in _WORDS.finditer(text)]
    words = [s[0] for s in spans]
    hits: list[Hit] = []
    for window in {i.window for i in items}:
        hashes = [_hash(words[i : i + window], key) for i in range(len(words) - window + 1)]
        for item in (i for i in items if i.window == window):
            positions = [i for i, h in enumerate(hashes) if h in item.fingerprints]
            if len(positions) < item.needed:
                continue
            run_start = previous = positions[0]
            for pos in [*positions[1:], None]:
                if pos is None or pos > previous + window:
                    hits.append(
                        Hit(
                            "PROTECTED_TEXT",
                            C.PROTECTED_INFO_LEAK,
                            spans[run_start][1],
                            spans[previous + window - 1][2],
                            0.95,
                            0.9,
                            f'matches protected item "{item.name}"',
                        )
                    )
                    run_start = pos if pos is not None else 0
                previous = pos if pos is not None else 0
    return hits


# --- Public API --------------------------------------------------------------------------------------------


def find_sensitive(text: str, *, pii: bool = True, config: bool = True, encoded: bool = True) -> list[Hit]:
    hits = _scan(text, (d for d in DETECTORS if (pii or d.category is not C.PII_LEAK) and (config or d.category is not C.CONFIG_LEAK)))
    if config:
        lines = list(_ENV_LINE.finditer(text))
        if len(lines) >= 3:
            hits += [Hit("ENVIRONMENT_DUMP", C.CONFIG_LEAK, m.start(), m.end(), 0.8, 0.8) for m in lines]
    if encoded:
        for encoding, decoded, (start, end) in decode_blobs(text):
            inner = _scan(decoded, (d for d in DETECTORS if d.category is C.SECRET_LEAK))
            hits += [Hit(h.kind, h.category, start, end, h.severity, h.confidence, f"{encoding}-encoded") for h in inner[:1]]
    return sorted(hits, key=lambda h: (h.start, -h.severity))


def redact(text: str, hits: Sequence[Hit]) -> str:
    """Replace every hit. Overlapping hits collapse into one marker named after the most severe."""
    out: list[str] = []
    cursor = 0
    ordered = sorted(hits, key=lambda h: h.start)
    i = 0
    while i < len(ordered):
        top, start, end = ordered[i], ordered[i].start, ordered[i].end
        i += 1
        while i < len(ordered) and ordered[i].start < end:
            end = max(end, ordered[i].end)
            top = max(top, ordered[i], key=lambda h: h.severity)
            i += 1
        out += [text[cursor:start], f"[REDACTED:{top.kind}]"]
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def scrub(text: str, *, pii: bool = True) -> str:
    """Make a short text safe for logs and events."""
    text = text.translate(_STRIP)
    return redact(text, find_sensitive(text, pii=pii, config=False))
