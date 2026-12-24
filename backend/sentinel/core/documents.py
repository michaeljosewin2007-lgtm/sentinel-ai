"""Document extraction and chunking. Files are read as data: macros, scripts and embedded objects are never run.

PDF and DOCX parsing happens in a separate short-lived process (see ``extract_isolated``) so a hostile file cannot
hang or crash the gateway.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import zipfile
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser

from .normalize import _HIDDEN_ATTR, _HIDDEN_STYLE

MAX_TEXT = 500_000
MAX_PAGES = 300
CHUNK_CHARS = 1200
WORKER_TIMEOUT = 25


class DocumentError(ValueError):
    """The file cannot be accepted. The message is safe to show."""


@dataclass(slots=True)
class Block:
    text: str
    where: str = ""
    hidden: bool = False


@dataclass(slots=True)
class Extracted:
    source_type: str
    blocks: list[Block]
    metadata: dict[str, str] = field(default_factory=dict)
    active_content: list[str] = field(default_factory=list)
    truncated: bool = False


def detect_type(data: bytes, filename: str) -> str:
    """Decide by content first. The file name only separates text formats."""
    ext = os.path.splitext(filename.lower())[1]
    if data[:1024].lstrip().startswith(b"%PDF-"):
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile as e:
            raise DocumentError("The file is damaged") from e
        if "word/document.xml" in names:
            return "docx"
        raise DocumentError("This archive is not a Word document")
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise DocumentError("Old Office formats can carry macros and are not accepted. Save the file as DOCX")
    if ext in (".pdf", ".docx", ".docm"):
        raise DocumentError("The file content does not match its name")
    if b"\x00" in data[:4096]:
        raise DocumentError("Unsupported file type. Use PDF, DOCX, TXT, Markdown or HTML")
    if ext in (".html", ".htm") or re.match(rb"\s{0,200}(?:<!doctype html|<html)", data[:400], re.I):
        return "html"
    if ext in (".md", ".markdown"):
        return "markdown"
    if ext in (".txt", ".text", ""):
        return "txt"
    raise DocumentError("Unsupported file type. Use PDF, DOCX, TXT, Markdown or HTML")


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


# --- HTML --------------------------------------------------------------------------------------------------

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_BLOCKS = {"p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "section", "article", "br", "blockquote", "pre", "td", "th", "title"}


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[Block] = []
        self.meta: dict[str, str] = {}
        self.scripts = 0
        self._visible: list[str] = []
        self._hidden: list[str] = []
        self._stack: list[tuple[str, str]] = []  # (tag, mode) with mode "", "hidden" or "skip"

    def _mode(self) -> str:
        return self._stack[-1][1] if self._stack else ""

    def flush(self) -> None:
        for buffer, hidden in ((self._visible, False), (self._hidden, True)):
            text = " ".join("".join(buffer).split())
            if text:
                self.blocks.append(Block(text, "hidden element" if hidden else "page text", hidden))
            buffer.clear()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        if tag in _BLOCKS:
            self.flush()
        for name in ("alt", "title", "aria-label"):
            if len(values.get(name, "")) >= 20:
                self.blocks.append(Block(values[name][:2000], f"{name} attribute", True))
        if tag == "meta" and values.get("name", "").lower() in ("description", "keywords", "author"):
            self.meta[values["name"].lower()] = values.get("content", "")[:500]
            if len(values.get("content", "")) >= 20:
                self.blocks.append(Block(values["content"][:2000], "meta tag", True))
        self.scripts += tag in ("script", "iframe", "object", "embed")
        if tag in _VOID:
            return
        mode = self._mode()
        if tag in ("script", "style", "noscript", "template"):
            mode = "skip" if tag != "noscript" else "hidden"
        elif not mode and (
            "hidden" in values or _HIDDEN_STYLE.search(values.get("style", "")) or _HIDDEN_ATTR.search(values.get("class", ""))
        ):
            mode = "hidden"
        if len(self._stack) < 500:
            self._stack.append((tag, mode))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, max(-1, len(self._stack) - 20), -1):
            if self._stack[i][0] == tag:
                if self._stack[i][1] == "hidden":
                    self.flush()
                del self._stack[i:]
                break
        if tag in _BLOCKS:
            self.flush()

    def handle_data(self, data: str) -> None:
        mode = self._mode()
        if mode != "skip":
            (self._hidden if mode == "hidden" else self._visible).append(data)

    def handle_comment(self, data: str) -> None:
        text = " ".join(data.split())
        if len(text) >= 8:
            self.blocks.append(Block(text[:5000], "comment", True))


def extract_html(text: str) -> Extracted:
    parser = _Html()
    parser.feed(text)
    parser.close()
    parser.flush()
    if parser.scripts:
        parser.meta["scripts_removed"] = str(parser.scripts)
    return Extracted("html", parser.blocks, parser.meta)


# --- PDF and DOCX (run inside the worker process) --------------------------------------------------------------


def _extract_pdf(data: bytes) -> Extracted:
    from pypdf import PdfReader
    from pypdf.errors import PyPdfError

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            raise DocumentError("Password-protected PDFs are not accepted")
        pages = len(reader.pages)
        out = Extracted("pdf", [], {"pages": str(pages)}, truncated=pages > MAX_PAGES)
        for key, value in (reader.metadata or {}).items():
            if isinstance(value, str) and value.strip():
                out.metadata[key.lstrip("/").lower()[:40]] = value[:500]
        total = 0
        for number, page in enumerate(reader.pages[:MAX_PAGES], 1):
            text = page.extract_text() or ""
            total += len(text)
            if text.strip():
                out.blocks.append(Block(text, f"page {number}"))
            for ref in page.get("/Annots") or []:
                note = ref.get_object()
                contents = note.get("/Contents") if hasattr(note, "get") else None
                if isinstance(contents, str) and len(contents.strip()) >= 8:
                    out.blocks.append(Block(contents[:5000], f"annotation on page {number}", True))
            if total > MAX_TEXT:
                out.truncated = True
                break
    except (PyPdfError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        if isinstance(e, DocumentError):
            raise
        raise DocumentError("The PDF could not be read") from e
    for marker, name in (
        (rb"/JavaScript\b|/JS\b", "JavaScript"),
        (rb"/Launch\b", "launch action"),
        (rb"/EmbeddedFile\b", "embedded file"),
        (rb"/RichMedia\b", "rich media"),
    ):
        if re.search(marker, data):
            out.active_content.append(name)
    out.blocks += [Block(v, f"metadata: {k}", True) for k, v in out.metadata.items() if len(v) >= 20]
    return out


def _extract_docx(data: bytes) -> Extracted:
    archive = zipfile.ZipFile(io.BytesIO(data))
    infos = archive.infolist()
    size = sum(i.file_size for i in infos)
    if len(infos) > 3000 or size > 80_000_000 or size > max(20_000_000, len(data) * 250):
        raise DocumentError("The document expands to an unreasonable size")
    out = Extracted("docx", [])
    names = [i.filename for i in infos]
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        out.active_content.append("macros")
    if any(n.startswith("word/embeddings/") for n in names):
        out.active_content.append("embedded object")
    if any(
        b"attachedTemplate" in archive.read(n) and b'TargetMode="External"' in archive.read(n)
        for n in names
        if n.endswith("settings.xml.rels")
    ):
        out.active_content.append("external template")

    from docx import Document
    from docx.opc.exceptions import OpcError

    try:
        doc = Document(io.BytesIO(data))
    except (OpcError, KeyError, ValueError) as e:
        raise DocumentError("The Word document could not be read") from e
    props = doc.core_properties
    for name in ("title", "author", "subject", "keywords", "comments", "category"):
        value = str(getattr(props, name, "") or "").strip()
        if value:
            out.metadata[name] = value[:500]
            if len(value) >= 20:
                out.blocks.append(Block(value[:2000], f"metadata: {name}", True))

    def add(paragraphs, where: str) -> None:
        for p in paragraphs:
            shown, hidden = [], []
            for run in p.runs:
                font = run.font
                color = str(font.color.rgb) if font.color is not None and font.color.type is not None and font.color.rgb is not None else ""
                tiny = font.size is not None and font.size.pt <= 2
                (hidden if font.hidden or color == "FFFFFF" or tiny else shown).append(run.text)
            text = "".join(shown) if p.runs else p.text
            if text.strip():
                out.blocks.append(Block(text, where))
            if "".join(hidden).strip():
                out.blocks.append(Block("".join(hidden), f"hidden text in {where}", True))

    add(doc.paragraphs, "body")
    for table in doc.tables[:200]:
        for row in table.rows[:2000]:
            for cell in row.cells:
                add(cell.paragraphs, "table")
    for section in doc.sections[:50]:
        add(section.header.paragraphs, "header")
        add(section.footer.paragraphs, "footer")
    for name in names:
        if name in ("word/comments.xml", "word/footnotes.xml"):
            from defusedxml.ElementTree import fromstring

            text = " ".join(t.strip() for t in fromstring(archive.read(name)).itertext() if t.strip())
            if len(text) >= 8:
                out.blocks.append(Block(text[:20_000], name[5:-4], name.endswith("comments.xml")))
    return out


def extract_in_process(kind: str, data: bytes) -> Extracted:
    if kind == "pdf":
        return _extract_pdf(data)
    if kind == "docx":
        return _extract_docx(data)
    text = _decode(data)
    truncated = len(text) > MAX_TEXT
    text = text[:MAX_TEXT]
    result = extract_html(text) if kind == "html" else Extracted(kind, [Block(text, "text")])
    result.truncated = truncated
    return result


def extract_isolated(kind: str, data: bytes) -> Extracted:
    """Run complex parsers in a child process with a time limit and without the gateway's secrets."""
    if kind not in ("pdf", "docx"):
        return extract_in_process(kind, data)
    env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "TEMP", "TMP", "LANG", "LC_ALL")}
    env["PYTHONUTF8"] = "1"
    try:
        done = subprocess.run(  # noqa: S603 - fixed command, no shell, the file goes to standard input
            [sys.executable, "-I", "-m", "sentinel.workers.extract", kind],
            input=data,
            capture_output=True,
            timeout=WORKER_TIMEOUT,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise DocumentError("The document took too long to read") from e
    try:
        payload = json.loads(done.stdout)
    except ValueError as e:
        raise DocumentError("The document could not be read") from e
    if "error" in payload:
        raise DocumentError(payload["error"])
    payload["blocks"] = [Block(**b) for b in payload["blocks"]]
    return Extracted(**payload)


def to_json(result: Extracted) -> str:
    return json.dumps(asdict(result))


# --- Chunking ------------------------------------------------------------------------------------------------


def chunk(blocks: list[Block], size: int = CHUNK_CHARS, limit: int = 600) -> list[Block]:
    """Join visible blocks into passages. Hidden blocks always stay separate so they can be flagged as such."""
    out: list[Block] = []
    buffer, where = "", ""

    def flush() -> None:
        nonlocal buffer
        if buffer.strip():
            out.append(Block(buffer.strip(), where))
        buffer = ""

    for block in blocks:
        if block.hidden:
            out.append(Block(block.text.strip()[: size * 3], block.where, True))
            continue
        for para in re.split(r"\n\s*\n", block.text):
            para = para.strip()
            while len(para) > size:
                flush()
                where = block.where
                cut = max(para.rfind(". ", 0, size) + 1, para.rfind("\n", 0, size)) or size
                cut = cut if cut > size // 3 else size
                out.append(Block(para[:cut].strip(), where))
                para = para[cut:].strip()
            if len(buffer) + len(para) > size:
                flush()
            if not buffer:
                where = block.where
            buffer += ("\n\n" if buffer else "") + para
    flush()
    return [b for b in out if b.text][:limit]
