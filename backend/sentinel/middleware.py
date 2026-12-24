"""Request-size limit and security headers as plain ASGI middleware."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from .config import get_settings

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
UPLOADS = ("/api/v1/documents", "/api/v1/console/documents")
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class _TooLarge(Exception):
    pass


class BodyLimit:
    """Counts bytes as they arrive, so a missing or false Content-Length does not help."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        s = get_settings()
        limit = s.max_upload_bytes + 100_000 if scope["path"] in UPLOADS else s.max_body_bytes
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        started = exceeded = False
        seen = 0

        async def limited() -> MutableMapping[str, Any]:
            nonlocal seen, exceeded
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                exceeded = True
                raise _TooLarge
            return message

        async def tracked(message: MutableMapping[str, Any]) -> None:
            nonlocal started
            if exceeded and not started:
                raise _TooLarge  # the framework turned our error into its own response
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            if declared.isdigit() and int(declared) > limit:
                raise _TooLarge
            await self.app(scope, limited, tracked)
        except _TooLarge:
            if started:
                raise
            body = json.dumps({"error": {"code": "body_too_large", "message": f"The request can be at most {limit} bytes"}}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 413,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                        (b"connection", b"close"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})


class SecurityHeaders:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        api = scope["path"].startswith("/api/")
        docs = scope["path"].startswith("/api/docs")

        async def add(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                ]
                if not docs:
                    headers.append((b"content-security-policy", CSP.encode()))
                if api:
                    headers.append((b"cache-control", b"no-store"))
                if get_settings().env == "production":
                    headers.append((b"strict-transport-security", b"max-age=31536000"))
                message["headers"] = [*message.get("headers", []), *headers]
            await send(message)

        await self.app(scope, receive, add)
