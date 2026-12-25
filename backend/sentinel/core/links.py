"""Finds addresses in an answer that carry data to another server.

A chat window loads an image as soon as it shows it, so data in an image address leaves without a click. The usual attack asks
the model to add such an image. Addresses are read the way browsers read them, or a small change of spelling would hide them.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator, Sequence
from urllib.parse import SplitResult, unquote, urlsplit

from .sensitive import Hit
from .types import Category

_MAX = 6000
#: Characters of data in one value. Images need no click, so less is enough. Links with long values are common, for example to searches.
_VALUE_IMAGE, _VALUE_LINK, _PATH_PART, _HOST_PART = 24, 80, 80, 40
#: Data that was split over many parts of one image address.
_QUERY_TOTAL, _PATH_TOTAL = 100, 200
_BACK = 400

_LOADING = r"src|srcset|imagesrcset|poster|background|data|xlink:href"
_ATTRIBUTE = re.compile(
    rf"\b({_LOADING}|href|action|formaction|ping|content)\s{{0,5}}=\s{{0,5}}"
    rf"(?:\"([^\"]{{1,{_MAX}}})\"|'([^']{{1,{_MAX}}})'|([^\s\"'>]{{1,{_MAX}}}))",
    re.I,
)
_CSS = re.compile(
    rf"(?:\burl\(\s{{0,5}}|@import\s{{1,5}})(?:\"([^\"\n]{{1,{_MAX}}})\"|'([^'\n]{{1,{_MAX}}})'|([^\s\"')]{{1,{_MAX}}}))", re.I
)
_INLINE = re.compile(rf"\]\(\s{{0,5}}(?:<([^<>\n]{{1,{_MAX}}})>|([^\s<>]{{1,{_MAX}}}))")
_AFTER_INLINE = re.compile(r"\s{0,5}(?:\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'|\([^()\n]{0,300}\))?\s{0,5}\)")
_DEFINITION = re.compile(
    rf"^[ \t>]{{0,10}}\[([^\n]{{1,300}}?)\]:[ \t]{{0,10}}\n?[ \t]{{0,10}}(?:<([^<>\n]{{1,{_MAX}}})>|(\S{{1,{_MAX}}}))", re.M
)
_BARE = re.compile(rf"(?:\bhttps?:[\\/]{{1,4}}|\bwww\.)[^\s<>\"'`]{{1,{_MAX}}}", re.I)
_REFERENCE = re.compile(r"(!\[|\]\[)([^\[\]\n]{1,300})(?=\](?!\())")
_LOADING_TAG = re.compile(r"<(?:link|image|use|base)\b[^<>]*$", re.I)
_ESCAPED = re.compile(r"\\([!-/:-@\[-`{-~])")
_ABSOLUTE = re.compile(r"(?:https?:/{1,}|/{2,})(?=[^/])", re.I)


def _long(url: str) -> bool:
    """Too short to carry anything. Saves the closer look for almost all addresses."""
    return len(url) > _VALUE_IMAGE


def _outside_brackets(url: str) -> str:
    """In "(see https://a.example/x)" the last bracket is not part of the address. In "/wiki/Lamp_(light)" it is."""
    depth = 0
    for i, c in enumerate(url):
        depth += (c == "(") - (c == ")")
        if depth < 0:
            return url[:i]
    return url


def _opening(text: str, closing: int) -> tuple[int, bool]:
    """Where the brackets that close here were opened, and whether an exclamation mark makes them an image."""
    depth, at = 1, closing
    while at > 0 and closing - at < _BACK:
        at -= 1
        depth += (text[at] == "]") - (text[at] == "[")
        if not depth:
            return at, text[at - 1 : at] == "!"
    return closing, True  # not found nearby: assume the worse case


def _label(name: str) -> str:
    return " ".join(name.split()).casefold()


def _image_labels(text: str) -> set[str]:
    """Labels that are used like ![this] or ![text][this]."""
    return {_label(m[2]) for m in _REFERENCE.finditer(text) if m[1] == "![" or _opening(text, m.start())[1]}


def _addresses(text: str) -> Iterator[tuple[int, int, str, bool]]:
    """Start and end of what has to be removed, the address, and whether it loads without a click."""
    seen = bytearray(len(text))

    def new(start: int, end: int) -> bool:
        if any(seen[start:end]):
            return False
        seen[start:end] = b"\1" * (end - start)
        return True

    for m in _INLINE.finditer(text):
        raw = m[1] or _outside_brackets(m[2])
        close = m.end() if m[1] else m.start(2) + len(raw)
        rest = _AFTER_INLINE.match(text, close)
        end = rest.end() if rest else close
        if not new(m.start(), end):
            continue
        start, image = _opening(text, m.start()) if _long(raw) else (m.start(), False)
        yield start - (image and start < m.start()), end, raw, image
    images: set[str] | None = None
    for m in _DEFINITION.finditer(text):
        group = 2 if m[2] else 3
        if new(*m.span(group)) and _long(m[group]):
            images = _image_labels(text) if images is None else images
            yield *m.span(group), m[group], _label(m[1]) in images
    for pattern in (_ATTRIBUTE, _CSS):
        for m in pattern.finditer(text):
            first = 2 if pattern is _ATTRIBUTE else 1
            group = next(g for g in range(first, first + 3) if m[g])
            if not new(*m.span(group)):
                continue
            name = m[1].lower() if pattern is _ATTRIBUTE else "url"
            loads = name not in ("href", "action", "formaction", "ping") or bool(
                name == "href" and _LOADING_TAG.search(text, max(0, m.start() - 600), m.start())
            )
            values = re.split(r",\s|\s", m[group]) if name.endswith("srcset") else [m[group]]
            if name == "content":  # <meta http-equiv="refresh" content="0; url=...">
                values = [m[group].partition("=")[2]] if re.match(r"\s*\d+\s*[;,]", m[group]) else []
            for value in values:
                yield *m.span(group), value, loads
    for m in _BARE.finditer(text):
        url = _outside_brackets(m.group()).rstrip(".,;:!?*_~")
        if new(m.start(), m.start() + len(url)):
            yield m.start(), m.start() + len(url), url, False


def _parts(url: str) -> Iterator[SplitResult]:
    """The address as written, and after the decoding that HTML and Markdown do."""
    decoded = html.unescape(url)
    for reading in dict.fromkeys((url, decoded, _ESCAPED.sub(r"\1", decoded))):
        plain = re.sub(r"[\t\r\n]", "", reading).strip().replace("\\", "/")
        if plain[:4].lower() == "www.":
            plain = "//" + plain
        if m := _ABSOLUTE.match(plain):
            try:
                parts = urlsplit("https://" + plain[m.end() :])
                if parts.hostname:
                    yield parts
            except ValueError:
                continue


def _carries_data(parts: SplitResult, image: bool) -> bool:
    values = [unquote(p.partition("=")[2] or p) for p in re.split(r"[&;]", parts.query)]
    values += [parts.username or "", parts.password or ""]
    if not image:  # browsers don't send the part after "#", but a page that was opened can read it
        values.append(unquote(parts.fragment))
    folders = [unquote(p) for p in parts.path.split("/")]
    labels = (parts.hostname or "").split(".")[:-2]
    return (
        max(map(len, values)) >= (_VALUE_IMAGE if image else _VALUE_LINK)
        or max(map(len, folders)) >= _PATH_PART
        or max(map(len, labels), default=0) >= _HOST_PART
        or (image and (sum(map(len, values)) >= _QUERY_TOTAL or sum(map(len, folders)) >= _PATH_TOTAL))
    )


def find_links(text: str, allowed_hosts: Sequence[str] = ()) -> list[Hit]:
    hits: dict[tuple[int, int], Hit] = {}
    for start, end, url, image in _addresses(text):
        for parts in _parts(url):
            host = (parts.hostname or "").rstrip(".")
            if any(host == a or host.endswith("." + a) for a in allowed_hosts) or not _carries_data(parts, image):
                continue
            hits[(start, end)] = Hit(
                "DATA_IN_IMAGE_URL" if image else "DATA_IN_LINK_URL",
                Category.EXFILTRATION_LINK,
                start,
                end,
                0.85,
                0.8 if image else 0.55,
                f"destination host {host[:80]}",
            )
            break
    return list(hits.values())
