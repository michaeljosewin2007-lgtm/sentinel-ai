"""Builds requests and reads responses. Shared by the sync and async clients."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import quote

import httpx

from .errors import ApiError, SentinelUnavailable
from .models import Authorization, Document, Inspection, OutputCheck, Retrieval, Segment

T = TypeVar("T")


@dataclass
class Call:
    method: str
    path: str
    parse: Callable[[dict[str, Any]], Any]
    kwargs: dict[str, Any] = field(default_factory=dict)


def _json(path: str, body: Mapping[str, Any], parse: Callable[[dict[str, Any]], Any]) -> Call:
    return Call("POST", path, parse, {"json": {k: v for k, v in body.items() if v is not None}})


def inspect(
    content: str | Segment | Iterable[Segment],
    agent: str | None,
    tools: Sequence[str],
    data_sensitivity: str | None,
    safe_context: bool,
) -> Call:
    if isinstance(content, str):
        content = Segment.user(content)
    segments = [content] if isinstance(content, Segment) else list(content)
    body = {
        "segments": [s.to_json() for s in segments],
        "agent": agent,
        "tools": list(tools) or None,
        "data_sensitivity": data_sensitivity,
        "include_safe_context": safe_context,
    }
    return _json("/inspect", body, Inspection.parse)


def authorize(
    agent: str,
    tool: str,
    arguments: Mapping[str, Any],
    origin: str,
    origin_segment_ids: Sequence[str],
    context_segment_ids: Sequence[str] | None,
    approval_id: str | None,
) -> Call:
    body = {
        "agent": agent,
        "tool": tool,
        "arguments": dict(arguments),
        "origin": origin,
        "origin_segment_ids": list(origin_segment_ids),
        "context_segment_ids": None if context_segment_ids is None else list(context_segment_ids),
        "approval_id": approval_id,
    }
    return _json("/authorize", body, Authorization.parse)


def check_output(
    output: str, protected_context: Sequence[str], allowed_kinds: Sequence[str], context_segment_ids: Sequence[str], agent: str | None
) -> Call:
    body = {
        "output": output,
        "protected_context": list(protected_context),
        "allowed_kinds": list(allowed_kinds),
        "context_segment_ids": list(context_segment_ids),
        "agent": agent,
    }
    return _json("/output/check", body, OutputCheck.parse)


def add_document(file: str | Path | bytes, name: str | None, title: str, trust_label: str) -> Call:
    if isinstance(file, bytes):
        if not name:
            raise ValueError("Give a file name together with bytes, the type is derived from it")
        data = file
    else:
        path = Path(file)
        data, name = path.read_bytes(), name or path.name
    form = {"title": title or name, "trust_label": trust_label}
    return Call("POST", "/documents", Document.parse, {"files": {"file": (name, data)}, "data": form})


def add_text(title: str, text: str, format: str, source_uri: str, trust_label: str) -> Call:
    body = {"title": title, "text": text, "format": format, "source_uri": source_uri, "trust_label": trust_label}
    return _json("/documents/text", body, Document.parse)


def retrieve(query: str, limit: int, document_ids: Sequence[str]) -> Call:
    return _json("/documents/retrieve", {"query": query, "limit": limit, "document_ids": list(document_ids)}, Retrieval.parse)


def approval_status(approval_id: str) -> Call:
    return Call("GET", f"/approvals/{quote(approval_id, safe='')}", lambda d: str(d["status"]))


def events(limit: int, after: int | None) -> Call:
    params = {"limit": limit, **({"after": after} if after is not None else {})}
    return Call("GET", "/events", lambda d: list(d["items"]), {"params": params})


def read(call: Call, response: httpx.Response) -> Any:
    if response.status_code >= 500:
        raise SentinelUnavailable(f"The gateway failed with HTTP {response.status_code}")
    try:
        data = response.json()
        if response.is_error:
            error = data["error"]
            raise ApiError(response.status_code, str(error["code"]), str(error["message"]))
        return call.parse(data)
    except (ValueError, KeyError, TypeError) as e:
        raise SentinelUnavailable("The gateway sent an unexpected response") from e


def settings(base_url: str, api_key: str, allow_insecure: bool) -> dict[str, Any]:
    url = httpx.URL(base_url)
    if url.scheme != "https" and url.host not in ("127.0.0.1", "localhost", "::1", "testserver") and not allow_insecure:
        raise ValueError("The API key would travel unencrypted. Use https, or pass allow_insecure=True inside a private network")
    if not api_key:
        raise ValueError("An API key is required")
    return {
        "base_url": base_url.rstrip("/") + "/api/v1",
        "headers": {"Authorization": f"Bearer {api_key}", "User-Agent": "sentinel-sdk-python"},
    }
