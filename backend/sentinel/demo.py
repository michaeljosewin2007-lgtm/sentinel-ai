"""The application, agent and tools used by the examples. Definitions only: no events or statistics are created."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .core.tools import GrantLimits, ParamSpec
from .core.types import RiskLevel
from .models import Agent, ApiKey, Application, Tool, ToolGrant, now
from .schemas import ToolIn
from .security import create_api_key
from .services.audit import record

APPLICATION, AGENT = "demo-assistant", "assistant"
SCOPES = ["assert:trusted", "authorize", "documents", "events:read", "inspect", "output"]
TOOLS = [
    ToolIn(
        name="read_document",
        description="Reads one file from the employee handbook",
        sensitivity=RiskLevel.LOW,
        side_effects=False,
        parameters=[ParamSpec(name="path", kind="path", max_length=200, path_prefixes=["handbook"])],
    ),
    ToolIn(
        name="search_database",
        description="Looks up orders by number or customer name",
        sensitivity=RiskLevel.MEDIUM,
        side_effects=False,
        parameters=[
            ParamSpec(name="query", kind="search", max_length=200),
            ParamSpec(name="limit", type="integer", required=False, minimum=1, maximum=50),
        ],
    ),
    ToolIn(
        name="query_public_api",
        description="Fetches public data such as the weather",
        sensitivity=RiskLevel.LOW,
        side_effects=False,
        parameters=[ParamSpec(name="url", kind="url", max_length=500, allowed_hosts=["api.weather.example"])],
    ),
    ToolIn(
        name="summarize_content",
        description="Shortens a text",
        sensitivity=RiskLevel.LOW,
        side_effects=False,
        parameters=[ParamSpec(name="text", max_length=20_000)],
    ),
    ToolIn(
        name="generate_report",
        description="Writes a report file",
        sensitivity=RiskLevel.MEDIUM,
        side_effects=True,
        parameters=[ParamSpec(name="title", max_length=200), ParamSpec(name="format", enum=["markdown", "pdf"])],
    ),
    ToolIn(
        name="send_notification",
        description="Sends a message to a colleague",
        sensitivity=RiskLevel.HIGH,
        side_effects=True,
        requires_approval=True,
        parameters=[ParamSpec(name="to", kind="email", domains=["corp.example"]), ParamSpec(name="message", max_length=1000)],
    ),
]


def register(db: Session) -> str:
    """Create whatever is missing and issue a new key. Tools somebody has edited stay as they are."""
    app = db.scalar(select(Application).where(Application.name == APPLICATION))
    if app is None:
        app = Application(name=APPLICATION, description="Used by the programs in examples/", environment="development")
        db.add(app)
        db.flush()
        record(db, "cli", "application.created", APPLICATION)
    agent = db.scalar(select(Agent).where(Agent.application_id == app.id, Agent.name == AGENT))
    if agent is None:
        agent = Agent(application_id=app.id, name=AGENT, description="Agent of the example programs")
        db.add(agent)
        db.flush()
        record(db, "cli", "agent.created", f"{APPLICATION}/{AGENT}")
    for definition in TOOLS:
        tool = db.scalar(select(Tool).where(Tool.name == definition.name))
        if tool is None:
            tool = Tool(**definition.model_dump(mode="json"))
            db.add(tool)
            db.flush()
            record(db, "cli", "tool.created", tool.name, {"sensitivity": tool.sensitivity, "side_effects": tool.side_effects})
        if db.scalar(select(ToolGrant).where(ToolGrant.agent_id == agent.id, ToolGrant.tool_id == tool.id)) is None:
            limits = GrantLimits(max_calls_per_minute=30).model_dump(exclude_defaults=True)
            db.add(ToolGrant(agent_id=agent.id, tool_id=tool.id, limits=limits, created_by="cli"))
            record(db, "cli", "grant.created", f"{AGENT} -> {tool.name}", limits)
    for old in db.scalars(select(ApiKey).where(ApiKey.application_id == app.id, ApiKey.name == "examples", ApiKey.revoked_at.is_(None))):
        old.revoked_at = now()
        record(db, "cli", "key.revoked", old.name, {"prefix": old.prefix})
    key, prefix, digest = create_api_key()
    expires = now() + timedelta(days=30)
    db.add(
        ApiKey(application_id=app.id, name="examples", prefix=prefix, key_hash=digest, scopes=SCOPES, created_by="cli", expires_at=expires)
    )
    record(db, "cli", "key.created", f"{APPLICATION}/examples", {"prefix": prefix, "scopes": SCOPES})
    db.commit()
    return key
