"""Shared fixtures. Database tests use a separate database (sentinel_test) in the project's own container."""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from sentinel.cli import _env, migrate

TEST_DB = os.environ.get("SENTINEL_TEST_DB", "sentinel_test")  # parts of the suite can run side by side with different names
assert TEST_DB.startswith("sentinel_test") and TEST_DB.isidentifier()
_owner = make_url(os.environ.get("SENTINEL_TEST_OWNER_URL") or _env("SENTINEL_OWNER_DATABASE_URL"))
_app = make_url(os.environ.get("SENTINEL_TEST_APP_URL") or _env("SENTINEL_DATABASE_URL"))
OWNER_URL = _owner.set(database=TEST_DB).render_as_string(hide_password=False)
os.environ.update(
    {
        "SENTINEL_ENV": "test",
        "SENTINEL_SECRET_KEY": secrets.token_urlsafe(40),
        "SENTINEL_COOKIE_SECURE": "false",
        "SENTINEL_CLASSIFIER": "none",
        "SENTINEL_DATABASE_URL": _app.set(database=TEST_DB).render_as_string(hide_password=False),
        "SENTINEL_ALLOWED_HOSTS": '["testserver","localhost","127.0.0.1"]',
        "SENTINEL_DB_POOL_SIZE": "4",
        "SENTINEL_RATE_LIMIT_PER_MINUTE": "100000",
        "SENTINEL_STATIC_DIR": "does-not-exist",
    }
)
PASSWORD = "correct-horse-battery-7"


@pytest.fixture(scope="session")
def database() -> Iterator[str]:
    try:
        admin = create_engine(_owner, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 3})
        with admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)"))
            c.execute(text(f"CREATE DATABASE {TEST_DB}"))
    except Exception as e:
        pytest.fail(f"PostgreSQL is not reachable. Start it with: docker compose up -d --wait ({type(e).__name__})")
    # Roles belong to the whole server, so parallel runs take turns here.
    with admin.connect() as c:
        c.execute(text("SELECT pg_advisory_lock(740021)"))
        migrate(OWNER_URL, _app.password or "")
        c.execute(text("SELECT pg_advisory_unlock(740021)"))
    yield OWNER_URL
    from sentinel.db import engine

    engine().dispose()
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)"))
    admin.dispose()


@pytest.fixture(scope="session")
def app(database: str):
    from sentinel.main import create_app

    return create_app()


@pytest.fixture
def owner(database: str):
    """A connection with owner rights, to look behind the API."""
    engine = create_engine(database)
    with engine.connect() as c:
        yield c
    engine.dispose()


@pytest.fixture(autouse=True)
def _fresh_limits():
    from sentinel.security import limiter
    from sentinel.services.runtime import runtime

    limiter.reset()
    runtime.clear()


class Client:
    """Thin wrapper that carries a session cookie with its CSRF token, or an API key."""

    def __init__(self, app, key: str | None = None) -> None:
        from fastapi.testclient import TestClient

        self.http = TestClient(app, raise_server_exceptions=False, headers={"Authorization": f"Bearer {key}"} if key else {})

    def login(self, username: str, password: str = PASSWORD) -> Client:
        r = self.http.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        self.http.headers["x-csrf-token"] = r.json()["csrf_token"]
        return self

    def call(self, method: str, path: str, expect: int | None = None, **kw):
        r = self.http.request(method, "/api/v1" + path, **kw)
        if expect is not None:
            assert r.status_code == expect, f"{method} {path}: {r.status_code} {r.text[:400]}"
        return r

    def get(self, path: str, expect: int | None = 200, **kw):
        return self.call("GET", path, expect, **kw).json()

    def post(self, path: str, json=None, expect: int | None = 200, **kw):
        r = self.call("POST", path, expect, json=json, **kw)
        return r.json() if r.content else None


@pytest.fixture(scope="session")
def users(app) -> dict[str, str]:
    from sentinel.db import session_factory
    from sentinel.models import User
    from sentinel.security import hash_password

    names = {role: f"{role}-{secrets.token_hex(3)}" for role in ("admin", "analyst", "viewer")}
    with session_factory()() as db:
        for role, name in names.items():
            db.add(User(username=name, password_hash=hash_password(PASSWORD), role=role))
        db.commit()
    return names


@pytest.fixture
def anonymous(app) -> Client:
    return Client(app)


@pytest.fixture
def admin(app, users) -> Client:
    return Client(app).login(users["admin"])


@pytest.fixture
def analyst(app, users) -> Client:
    return Client(app).login(users["analyst"])


@pytest.fixture
def viewer(app, users) -> Client:
    return Client(app).login(users["viewer"])


class Workspace:
    """One application with keys, an agent and tools of its own."""

    def __init__(self, app, admin: Client) -> None:
        self.app, self.admin = app, admin
        self.tag = secrets.token_hex(3)
        self.application = admin.post("/applications", {"name": f"app-{self.tag}"}, 201)
        self.id = self.application["id"]
        self.agent = admin.post("/agents", {"application_id": self.id, "name": "helper"}, 201)

    def key(self, *scopes: str) -> Client:
        body = {"name": "test", "scopes": list(scopes or ("inspect", "authorize", "output", "documents", "events:read"))}
        return Client(self.app, self.admin.post(f"/applications/{self.id}/keys", body, 201)["key"])

    def tool(self, name: str, *, sensitivity="LOW", side_effects=False, grant=True, limits=None, **kw) -> dict:
        tool = self.admin.post(
            "/tools", {"name": f"{name}_{self.tag}", "sensitivity": sensitivity, "side_effects": side_effects, **kw}, 201
        )
        if grant:
            tool["grant"] = self.admin.post("/grants", {"agent_id": self.agent["id"], "tool_id": tool["id"], "limits": limits or {}}, 201)
        return tool


@pytest.fixture
def space(app, admin) -> Workspace:
    return Workspace(app, admin)
