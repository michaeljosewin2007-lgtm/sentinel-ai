"""One conversation. It collects the segment IDs of everything the model reads and reports them with every tool call.

Forgetting to report context is the easiest way to weaken the gateway, so this is the recommended entry point for agents.
"""

from __future__ import annotations

import functools
import inspect as _inspect
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, ParamSpec, TypeVar

from .errors import ActionBlocked, ReviewRequired
from .models import OUTSIDE, Authorization, Inspection, OutputCheck, Retrieval, Segment

if TYPE_CHECKING:
    from .client import AsyncSentinel, Sentinel

P = ParamSpec("P")
R = TypeVar("R")
LIMIT = 200  # the gateway accepts this many segments per request


class _Context:
    def __init__(self, agent: str) -> None:
        self.agent = agent
        self.segment_ids: list[str] = []
        self._keep: list[str] = []  # from outside, or suspicious

    def _add(self, ids: Iterable[str], keep: Iterable[str] = ()) -> None:
        self.segment_ids += [i for i in ids if i not in self.segment_ids]
        self._keep += [i for i in keep if i not in self._keep]

    def _inspected(self, result: Inspection) -> Inspection:
        rows = result.raw["segments"]
        keep = [s for s in rows if s["effective_label"] in OUTSIDE or s.get("tainted_by") or s.get("decision", "ALLOW") != "ALLOW"]
        self._add(result.segment_ids, [s["segment_id"] for s in keep])
        return result

    def _retrieved(self, result: Retrieval) -> Retrieval:
        self._add([p.segment_id for p in result.passages], [p.segment_id for p in result.passages if p.trust_label in OUTSIDE])
        return result

    @property
    def _context(self) -> list[str]:
        """What to report. In a long conversation the newest segments, but always with those from outside and the suspicious ones."""
        kept = self._keep[-LIMIT // 2 :]
        return kept + [i for i in self.segment_ids if i not in kept][len(kept) - LIMIT :]


def _arguments(function: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    bound = _inspect.signature(function).bind(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def _enforce(result: Authorization) -> None:
    if not result.allowed:
        raise (ReviewRequired if result.needs_review else ActionBlocked)(result)


class Session(_Context):
    def __init__(self, client: Sentinel, agent: str) -> None:
        super().__init__(agent)
        self._client = client

    def inspect(self, content: str | Segment | Iterable[Segment], **options: Any) -> Inspection:
        return self._inspected(self._client.inspect(content, agent=self.agent, **options))

    def retrieve(self, query: str, **options: Any) -> Retrieval:
        return self._retrieved(self._client.retrieve(query, **options))

    def check_output(self, output: str, *, protected_context: Sequence[str] = (), allowed_kinds: Sequence[str] = ()) -> OutputCheck:
        result = self._client.check_output(
            output, protected_context=protected_context, allowed_kinds=allowed_kinds, context_segment_ids=self._context, agent=self.agent
        )
        self._add([result.segment_id])
        return result

    def authorize(
        self, tool: str, arguments: Mapping[str, Any], *, origin: str = "USER_INPUT", approval_id: str | None = None
    ) -> Authorization:
        return self._client.authorize(
            self.agent, tool, arguments, origin=origin, context_segment_ids=self._context, approval_id=approval_id
        )

    def guard(self, tool: str, *, origin: str = "USER_INPUT") -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Decorator: ask the gateway before every call and raise instead of running when it says no.

        The function's arguments are sent for checking under their parameter names. To repeat a call that a person
        approved, use ``function.approved(approval_id, ...)``.
        """

        def wrap(function: Callable[P, R]) -> Callable[P, R]:
            def run(approval_id: str | None, args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
                _enforce(self.authorize(tool, _arguments(function, args, kwargs), origin=origin, approval_id=approval_id))
                return function(*args, **kwargs)

            @functools.wraps(function)
            def guarded(*args: P.args, **kwargs: P.kwargs) -> R:
                return run(None, args, kwargs)

            guarded.approved = lambda approval_id, *a, **k: run(approval_id, a, k)  # type: ignore[attr-defined]
            return guarded

        return wrap


class AsyncSession(_Context):
    def __init__(self, client: AsyncSentinel, agent: str) -> None:
        super().__init__(agent)
        self._client = client

    async def inspect(self, content: str | Segment | Iterable[Segment], **options: Any) -> Inspection:
        return self._inspected(await self._client.inspect(content, agent=self.agent, **options))

    async def retrieve(self, query: str, **options: Any) -> Retrieval:
        return self._retrieved(await self._client.retrieve(query, **options))

    async def check_output(self, output: str, *, protected_context: Sequence[str] = (), allowed_kinds: Sequence[str] = ()) -> OutputCheck:
        result = await self._client.check_output(
            output, protected_context=protected_context, allowed_kinds=allowed_kinds, context_segment_ids=self._context, agent=self.agent
        )
        self._add([result.segment_id])
        return result

    async def authorize(
        self, tool: str, arguments: Mapping[str, Any], *, origin: str = "USER_INPUT", approval_id: str | None = None
    ) -> Authorization:
        return await self._client.authorize(
            self.agent, tool, arguments, origin=origin, context_segment_ids=self._context, approval_id=approval_id
        )

    def guard(self, tool: str, *, origin: str = "USER_INPUT") -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
        def wrap(function: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
            async def run(approval_id: str | None, args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
                _enforce(await self.authorize(tool, _arguments(function, args, kwargs), origin=origin, approval_id=approval_id))
                return await function(*args, **kwargs)

            @functools.wraps(function)
            async def guarded(*args: P.args, **kwargs: P.kwargs) -> R:
                return await run(None, args, kwargs)

            guarded.approved = lambda approval_id, *a, **k: run(approval_id, a, k)  # type: ignore[attr-defined]
            return guarded

        return wrap
