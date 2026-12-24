"""Everything that is stored or logged goes through here first."""

from __future__ import annotations

import logging
from typing import Any

from ..core.sensitive import scrub


def clean_text(value: str) -> str:
    """Remove what PostgreSQL and JSON cannot carry: NUL and lone surrogates."""
    return value.replace("\x00", "").encode("utf-8", "replace").decode()


def safe_json(value: Any, limit: int = 1000, *, pii: bool = True) -> Any:
    if isinstance(value, str):
        return scrub(clean_text(value)[: limit * 2], pii=pii)[:limit]
    if isinstance(value, dict):
        return {str(safe_json(k, 120, pii=pii)): safe_json(v, limit, pii=pii) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [safe_json(v, limit, pii=pii) for v in value]
    if isinstance(value, bool | int | float) or value is None:
        return value
    return safe_json(str(value), limit, pii=pii)


class RedactingFilter(logging.Filter):
    """Last line of defence for server logs: rewrite the finished message without secrets."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        clean = scrub(message)
        if clean != message:
            record.msg, record.args = clean, None
        if record.exc_info and record.exc_info[1] is not None:
            # Exception text may quote input. Keep the type and location only.
            kind, _, tb = record.exc_info
            while tb and tb.tb_next:
                tb = tb.tb_next
            where = f"{tb.tb_frame.f_code.co_filename}:{tb.tb_lineno}" if tb else "unknown"
            record.msg, record.args = f"{record.msg} [{kind.__name__ if kind else 'error'} at {where}]", None
            record.exc_info = record.exc_text = None
        return True


def install_log_redaction() -> None:
    redact = RedactingFilter()
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access", "sentinel"):
        logger = logging.getLogger(name)
        logger.addFilter(redact)
        for handler in logger.handlers:
            handler.addFilter(redact)
