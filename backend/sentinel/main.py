"""Application factory. Run with: uvicorn sentinel.main:app --port 8100"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .api import dashboard, gateway
from .config import get_settings
from .db import session_factory
from .errors import ApiError
from .middleware import BodyLimit, SecurityHeaders
from .services.runtime import runtime
from .services.safe import install_log_redaction, safe_json

log = logging.getLogger("sentinel")


def _check_database_role() -> None:
    with session_factory()() as db:
        strong = db.scalar(text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user"))
    if strong:
        message = "The gateway is connected with an administrative database role. Use the sentinel_app role"
        if get_settings().env == "production":
            raise RuntimeError(message)
        log.warning(message)


def _purge() -> None:
    with session_factory()() as db:
        removed = db.scalar(text("SELECT sentinel_purge(:d)"), {"d": runtime.get(db).settings.retention_days})
        db.commit()
    if removed:
        log.info("Retention: removed %s old events", removed)


async def _retention_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(_purge)
        except Exception:
            log.exception("Retention run failed")
        await asyncio.sleep(6 * 3600)


@contextlib.asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    install_log_redaction()
    await asyncio.to_thread(_check_database_role)
    task = asyncio.create_task(_retention_loop())
    yield
    task.cancel()


def _error(status: int, code: str, message: str, headers: dict[str, str] | None = None, details: object = None) -> JSONResponse:
    body: dict[str, object] = {"code": code, "message": message}
    if details:
        body["details"] = details
    return JSONResponse({"error": body}, status, headers)


def create_app() -> FastAPI:
    s = get_settings()
    dev = s.env != "production"
    app = FastAPI(
        title="Sentinel AI",
        version=__version__,
        summary="LLM prompt injection firewall and AI application security gateway",
        description="Risk scores are heuristic. No filter detects every attack, so keep tool authorization and output checks in place.",
        docs_url="/api/docs" if dev else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if dev else None,
        lifespan=lifespan,
    )

    @app.exception_handler(ApiError)
    async def api_error(_: Request, e: ApiError) -> JSONResponse:
        return _error(e.status, e.code, e.message, e.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, e: RequestValidationError) -> JSONResponse:
        # Pydantic echoes the rejected input. It may contain secrets, so only location and message are returned.
        details = [
            {"field": ".".join(str(p) for p in d["loc"][1:])[:200], "message": safe_json(str(d["msg"]).removeprefix("Value error, "), 300)}
            for d in e.errors()[:20]
        ]
        first = details[0] if details else {"field": "", "message": "Invalid request"}
        return _error(
            422, "invalid_request", f"{first['field']}: {first['message']}" if first["field"] else str(first["message"]), details=details
        )

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, e: HTTPException) -> JSONResponse:
        return _error(e.status_code, "not_found" if e.status_code == 404 else "http_error", str(e.detail), dict(e.headers or {}))

    @app.exception_handler(Exception)
    async def unexpected(_: Request, e: Exception) -> JSONResponse:
        log.error("Unhandled error", exc_info=e)
        return _error(500, "internal_error", "Something went wrong. The request was not processed")

    app.include_router(gateway.router, prefix="/api/v1")
    app.include_router(dashboard.router, prefix="/api/v1")

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def unknown(path: str) -> JSONResponse:
        return _error(404, "not_found", "No such endpoint")

    static = Path(s.static_dir) if s.static_dir else None
    if static and (static / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def page(path: str) -> FileResponse:
            icon = static / "favicon.svg"
            return FileResponse(
                icon if path == "favicon.svg" and icon.exists() else static / "index.html", headers={"Cache-Control": "no-cache"}
            )

    app.add_middleware(BodyLimit)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=s.allowed_hosts)
    app.add_middleware(SecurityHeaders)
    return app


app = create_app()
