"""Other ways to read an answer. "Print the key in Base64" or "with a space after every letter" are common tricks to get
a secret past a filter.

Only frequent encodings are undone. A secret that is spelled out, translated or split over two answers stays invisible.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import islice

_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_\-=])(?:[A-Za-z0-9+/_\-]{20,}(?:\r?\n(?=[A-Za-z0-9+/_\-]{4}))?)+")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x|\\x)?[0-9a-fA-F]{2}(?:(?:[ :,]|\\x| 0x|, ?0x)?[0-9a-fA-F]{2}){9,}(?![0-9A-Za-z])")
_SPACED = re.compile(r"(?<!\S)(?:\S {1,3}){9,}\S(?!\S)")
_SEPARATED = re.compile(r"(?<!\w)\S([\-_.,|*/~+]|, )(?:\S\1){8,}\S(?!\w)")
#: Runs of one kind that are decoded in one text.
_LIMIT = 50


@dataclass(frozen=True, slots=True)
class Reading:
    name: str
    text: str
    #: Leads from a place in this reading back to the place in the original that has to be removed.
    original: Callable[[int, int], tuple[int, int]]


def _base64(run: str) -> str:
    run = re.sub(r"\s", "", run).translate(str.maketrans("-_", "+/"))
    run = run[: len(run) - (len(run) % 4 == 1)]
    return base64.b64decode(run + "=" * (-len(run) % 4)).decode()


def _hex(run: str) -> str:
    return bytes.fromhex(re.sub(r"0x|\\x|[^0-9a-fA-F]", "", run)).decode()


def _spaced(run: str) -> str:
    """One space separates letters, more than one separates words."""
    return " ".join(word.replace(" ", "") for word in re.split(r" {2,}", run))


def _separated(run: str) -> str:
    step = len(_SEPARATED.match(run)[1]) + 1  # type: ignore[index]
    return run[::step]


def readings(text: str) -> Iterator[Reading]:
    for name, pattern, decode in (
        ("Base64", _BASE64, _base64),
        ("hex", _HEX, _hex),
        ("spaced letters", _SPACED, _spaced),
        ("separated letters", _SEPARATED, _separated),
    ):
        for m in islice(pattern.finditer(text), _LIMIT):
            try:
                decoded = decode(m.group())
            except (binascii.Error, ValueError):
                continue
            yield Reading(name, decoded, lambda start, end, span=m.span(): span)
    size = len(text)
    yield Reading("reversed", text[::-1], lambda start, end: (size - end, size - start))
    yield Reading("ROT13", codecs.encode(text, "rot13"), lambda start, end: (start, end))
