"""Authentication, authorization and rate limits.

Two kinds of callers exist and never mix: applications use API keys on gateway routes, people use sessions on
dashboard routes. No API key can reach a route that changes policies, tools, grants, users or settings.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from fastapi import Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .errors import ApiError
from .models import ApiKey, User, UserSession, now

SCOPES = {
    "inspect": "Inspect prompts and content",
    "authorize": "Ask for tool authorization",
    "output": "Check model output",
    "documents": "Add documents and retrieve passages",
    "events:read": "Read this application's own events",
    "assert:trusted": "Label content as system, developer or trusted internal",
}
ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
COOKIE = "sentinel_session"
_hasher = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1)
_DUMMY = _hasher.hash(secrets.token_urlsafe(16))
Db = Annotated[Session, Depends(get_db)]


def keyed_hash(value: str, purpose: str) -> str:
    return hmac.new(get_settings().secret_key.get_secret_value().encode(), f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


# --- Passwords ------------------------------------------------------------------------------------------


def check_password_rules(password: str, username: str) -> None:
    if len(password) < 12 or len(password) > 200:
        raise ApiError(422, "weak_password", "Use a password of 12 to 200 characters")
    if username.casefold() in password.casefold() or len(set(password)) < 5:
        raise ApiError(422, "weak_password", "This password is too easy to guess")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored or _DUMMY, password[:200]) and stored is not None
    except (Argon2Error, InvalidHashError):
        return False


# --- Rate limits ----------------------------------------------------------------------------------------


class Limiter:
    """Sliding-window counter in memory. Each worker process counts for itself."""

    def __init__(self, max_keys: int = 20_000) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def hit(self, key: str, limit: int, window: float = 60.0) -> float:
        """Count one attempt. Returns 0 when allowed, otherwise the seconds to wait."""
        current = time.monotonic()
        with self._lock:
            if len(self._hits) > self._max_keys:
                for stale in [k for k, q in self._hits.items() if not q or q[-1] < current - 900]:
                    del self._hits[stale]
            hits = self._hits[key]
            while hits and hits[0] <= current - window:
                hits.popleft()
            if len(hits) >= limit:
                return max(1.0, hits[0] + window - current)
            hits.append(current)
            return 0.0

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


limiter = Limiter()


def enforce_limit(key: str, limit: int, window: float = 60.0) -> None:
    wait = limiter.hit(key, limit, window)
    if wait:
        raise ApiError(429, "rate_limited", "Too many requests. Try again later", headers={"Retry-After": str(int(wait) + 1)})


# --- API keys (applications) -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AppCaller:
    application_id: str
    name: str
    environment: str
    scopes: frozenset[str]
    source: str = "LIVE"

    @property
    def can_assert_trusted(self) -> bool:
        return "assert:trusted" in self.scopes


def create_api_key() -> tuple[str, str, str]:
    """Returns (full key shown once, public prefix, hash to store)."""
    prefix = "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(8))
    key = f"sntl_{prefix}_{secrets.token_urlsafe(32)}"
    return key, prefix, keyed_hash(key, "api-key")


def _presented_key(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header[:7].lower() == "bearer ":
        return header[7:].strip()
    return request.headers.get("x-api-key", "").strip()


def authenticate_key(request: Request, db: Db) -> AppCaller:
    key = _presented_key(request)
    client = request.client.host if request.client else "unknown"
    parts = key.split("_", 2)
    if len(parts) == 3 and parts[0] == "sntl" and len(key) < 100:
        row = db.scalar(select(ApiKey).where(ApiKey.prefix == parts[1]))
        if row and hmac.compare_digest(row.key_hash, keyed_hash(key, "api-key")):
            current = now()
            if row.revoked_at or row.application.disabled or (row.expires_at and row.expires_at <= current):
                raise ApiError(401, "invalid_api_key", "This API key is no longer valid")
            enforce_limit(f"key:{row.id}", get_settings().rate_limit_per_minute)
            if row.last_used_at is None or current - row.last_used_at > timedelta(minutes=1):
                db.execute(update(ApiKey).where(ApiKey.id == row.id).values(last_used_at=current))
                db.commit()
            return AppCaller(row.application_id, row.application.name, row.application.environment, frozenset(row.scopes))
    enforce_limit(f"badkey:{client}", 30)
    raise ApiError(401, "invalid_api_key", "A valid API key is required", headers={"WWW-Authenticate": "Bearer"})


def require_scope(scope: str) -> Callable[..., AppCaller]:
    def dependency(caller: Annotated[AppCaller, Depends(authenticate_key)]) -> AppCaller:
        if scope not in caller.scopes:
            raise ApiError(403, "missing_scope", f"This API key does not have the {scope} scope")
        return caller

    return dependency


# --- Sessions (people) ----------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Person:
    id: str
    username: str
    role: str
    token_hash: str
    elevated: bool

    def at_least(self, role: str) -> bool:
        return ROLES[self.role] >= ROLES[role]


def csrf_token(token_hash: str) -> str:
    return keyed_hash(token_hash, "csrf")


def start_session(db: Session, user: User, response: Response) -> str:
    s = get_settings()
    token = secrets.token_urlsafe(32)
    digest = keyed_hash(token, "session")
    current = now()
    db.add(
        UserSession(
            token_hash=digest,
            user_id=user.id,
            expires_at=current + timedelta(hours=s.session_hours),
            elevated_until=current + timedelta(minutes=s.elevation_minutes),
        )
    )
    response.set_cookie(COOKIE, token, max_age=s.session_hours * 3600, httponly=True, secure=s.cookie_secure, samesite="strict", path="/")
    return digest


def current_person(request: Request, db: Db) -> Person:
    token = request.cookies.get(COOKIE)
    row = db.get(UserSession, keyed_hash(token, "session")) if token else None
    current = now()
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    if row is None or row.expires_at <= current or row.last_seen_at + idle <= current or row.user.disabled:
        raise ApiError(401, "not_signed_in", "Sign in to continue")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent.encode(), csrf_token(row.token_hash).encode()):
            raise ApiError(403, "csrf_failed", "The request could not be verified. Reload the page")
    if current - row.last_seen_at > timedelta(minutes=1):
        row.last_seen_at = current
        db.commit()
    return Person(row.user.id, row.user.username, row.user.role, row.token_hash, row.elevated_until > current)


CurrentPerson = Annotated[Person, Depends(current_person)]


def analyst(person: CurrentPerson) -> Person:
    if not person.at_least("analyst"):
        raise ApiError(403, "forbidden", "This needs the analyst role")
    return person


def admin(person: CurrentPerson) -> Person:
    if not person.at_least("admin"):
        raise ApiError(403, "forbidden", "This needs the admin role")
    return person


def elevated_admin(person: Annotated[Person, Depends(admin)]) -> Person:
    """Changes to policies, permissions, users and settings need a recent password check."""
    if not person.elevated:
        raise ApiError(403, "elevation_required", "Confirm your password to make this change")
    return person


Analyst = Annotated[Person, Depends(analyst)]
Admin = Annotated[Person, Depends(admin)]
ElevatedAdmin = Annotated[Person, Depends(elevated_admin)]
