"""Sync and async clients. Both raise ``SentinelUnavailable`` when no decision could be made: they never allow by accident."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx

from . import _calls
from .errors import SentinelUnavailable
from .models import Authorization, Document, Inspection, OutputCheck, Retrieval, Segment
from .session import AsyncSession, Session

Content = str | Segment | Iterable[Segment]


class Sentinel:
    def __init__(
        self,
        api_key: str,
        base_url: str = "http://127.0.0.1:8100",
        *,
        timeout: float = 15.0,
        allow_insecure: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._http = httpx.Client(**_calls.settings(base_url, api_key, allow_insecure), timeout=timeout, transport=transport)

    def _send(self, call: _calls.Call) -> Any:
        try:
            response = self._http.request(call.method, call.path, **call.kwargs)
        except httpx.HTTPError as e:
            raise SentinelUnavailable(f"The gateway cannot be reached ({type(e).__name__})") from None
        return _calls.read(call, response)

    def inspect(
        self,
        content: Content,
        *,
        agent: str | None = None,
        tools: Sequence[str] = (),
        data_sensitivity: str | None = None,
        safe_context: bool = False,
    ) -> Inspection:
        """Check content before a model reads it. A plain string counts as user input."""
        return self._send(_calls.inspect(content, agent, tools, data_sensitivity, safe_context))

    def authorize(
        self,
        agent: str,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        origin: str = "USER_INPUT",
        origin_segment_ids: Sequence[str] = (),
        context_segment_ids: Sequence[str] | None = None,
        approval_id: str | None = None,
    ) -> Authorization:
        """Ask whether an agent may run a tool. Pass everything the model has read as ``context_segment_ids``."""
        return self._send(_calls.authorize(agent, tool, arguments, origin, origin_segment_ids, context_segment_ids, approval_id))

    def check_output(
        self,
        output: str,
        *,
        protected_context: Sequence[str] = (),
        allowed_kinds: Sequence[str] = (),
        context_segment_ids: Sequence[str] = (),
        agent: str | None = None,
    ) -> OutputCheck:
        """Check a model's answer. Show ``safe_output`` instead of the original."""
        return self._send(_calls.check_output(output, protected_context, allowed_kinds, context_segment_ids, agent))

    def add_document(
        self, file: str | Path | bytes, *, name: str | None = None, title: str = "", trust_label: str = "UNTRUSTED_DOCUMENT"
    ) -> Document:
        return self._send(_calls.add_document(file, name, title, trust_label))

    def add_text(
        self, title: str, text: str, *, format: str = "txt", source_uri: str = "", trust_label: str = "UNTRUSTED_DOCUMENT"
    ) -> Document:
        return self._send(_calls.add_text(title, text, format, source_uri, trust_label))

    def retrieve(self, query: str, *, limit: int = 5, document_ids: Sequence[str] = ()) -> Retrieval:
        """Find passages in scanned documents. Flagged passages are left out."""
        return self._send(_calls.retrieve(query, limit, document_ids))

    def approval_status(self, approval_id: str) -> str:
        return self._send(_calls.approval_status(approval_id))

    def events(self, *, limit: int = 50, after: int | None = None) -> list[dict[str, Any]]:
        return self._send(_calls.events(limit, after))

    def session(self, agent: str) -> Session:
        """Start a conversation that remembers what the model has read."""
        return Session(self, agent)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Sentinel:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class AsyncSentinel:
    """Same methods as ``Sentinel``, awaited."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "http://127.0.0.1:8100",
        *,
        timeout: float = 15.0,
        allow_insecure: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._http = httpx.AsyncClient(**_calls.settings(base_url, api_key, allow_insecure), timeout=timeout, transport=transport)

    async def _send(self, call: _calls.Call) -> Any:
        try:
            response = await self._http.request(call.method, call.path, **call.kwargs)
        except httpx.HTTPError as e:
            raise SentinelUnavailable(f"The gateway cannot be reached ({type(e).__name__})") from None
        return _calls.read(call, response)

    async def inspect(
        self,
        content: Content,
        *,
        agent: str | None = None,
        tools: Sequence[str] = (),
        data_sensitivity: str | None = None,
        safe_context: bool = False,
    ) -> Inspection:
        return await self._send(_calls.inspect(content, agent, tools, data_sensitivity, safe_context))

    async def authorize(
        self,
        agent: str,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        origin: str = "USER_INPUT",
        origin_segment_ids: Sequence[str] = (),
        context_segment_ids: Sequence[str] | None = None,
        approval_id: str | None = None,
    ) -> Authorization:
        return await self._send(_calls.authorize(agent, tool, arguments, origin, origin_segment_ids, context_segment_ids, approval_id))

    async def check_output(
        self,
        output: str,
        *,
        protected_context: Sequence[str] = (),
        allowed_kinds: Sequence[str] = (),
        context_segment_ids: Sequence[str] = (),
        agent: str | None = None,
    ) -> OutputCheck:
        return await self._send(_calls.check_output(output, protected_context, allowed_kinds, context_segment_ids, agent))

    async def add_document(
        self, file: str | Path | bytes, *, name: str | None = None, title: str = "", trust_label: str = "UNTRUSTED_DOCUMENT"
    ) -> Document:
        return await self._send(_calls.add_document(file, name, title, trust_label))

    async def add_text(
        self, title: str, text: str, *, format: str = "txt", source_uri: str = "", trust_label: str = "UNTRUSTED_DOCUMENT"
    ) -> Document:
        return await self._send(_calls.add_text(title, text, format, source_uri, trust_label))

    async def retrieve(self, query: str, *, limit: int = 5, document_ids: Sequence[str] = ()) -> Retrieval:
        return await self._send(_calls.retrieve(query, limit, document_ids))

    async def approval_status(self, approval_id: str) -> str:
        return await self._send(_calls.approval_status(approval_id))

    async def events(self, *, limit: int = 50, after: int | None = None) -> list[dict[str, Any]]:
        return await self._send(_calls.events(limit, after))

    def session(self, agent: str) -> AsyncSession:
        return AsyncSession(self, agent)

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> AsyncSentinel:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
