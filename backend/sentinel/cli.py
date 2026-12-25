"""Administration commands: python -m sentinel.cli --help"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

APP_ROLE = "sentinel_app"
#: What the running gateway may do. Audit entries and policy history are insert-only, events can only be reviewed.
GRANTS = {
    "security_events": "SELECT, INSERT, UPDATE (review_status, review_note, reviewed_by, reviewed_at)",
    "audit_log": "SELECT, INSERT",
    "policy_versions": "SELECT, INSERT",
    "lab_runs": "SELECT, INSERT",
    "segments": "SELECT, INSERT",
    "approvals": "SELECT, INSERT, UPDATE",
    "documents": "SELECT, INSERT, UPDATE, DELETE",
    "document_chunks": "SELECT, INSERT",
    **dict.fromkeys(
        ("users", "sessions", "applications", "api_keys", "agents", "tools", "tool_grants", "policies", "protected_items", "settings"),
        "SELECT, INSERT, UPDATE, DELETE",
    ),
}
_PURGE = """
CREATE OR REPLACE FUNCTION sentinel_purge(keep_days integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE removed integer;
BEGIN
  IF keep_days < 1 THEN RAISE EXCEPTION 'retention must be at least one day'; END IF;
  DELETE FROM security_events WHERE created_at < now() - make_interval(days => keep_days);
  GET DIAGNOSTICS removed = ROW_COUNT;
  DELETE FROM segments WHERE document_id IS NULL AND created_at < now() - make_interval(days => keep_days);
  DELETE FROM approvals WHERE requested_at < now() - make_interval(days => keep_days);
  DELETE FROM sessions WHERE expires_at < now();
  RETURN removed;
END $$;
"""
_APPEND_ONLY = """
CREATE OR REPLACE FUNCTION sentinel_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'this table is append-only'; END $$;
DROP TRIGGER IF EXISTS append_only ON {table};
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION sentinel_append_only();
"""


def migrate(owner_url: str, app_password: str) -> None:
    from alembic import command
    from alembic.config import Config

    from .services.runtime import seed_policies

    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    cfg.set_main_option("sqlalchemy.url", owner_url.replace("%", "%%"))
    command.upgrade(cfg, "head")

    engine = create_engine(owner_url, hide_parameters=True)
    with engine.begin() as c:
        if not c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}):
            c.execute(text(f"CREATE ROLE {APP_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"))
        quoted = c.scalar(text("SELECT quote_literal(:p)"), {"p": app_password})
        c.exec_driver_sql(f"ALTER ROLE {APP_ROLE} PASSWORD {quoted}".replace("%", "%%"))
        c.execute(text(f"REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO {APP_ROLE}"))
        for table, rights in GRANTS.items():
            c.execute(text(f"REVOKE ALL ON {table} FROM {APP_ROLE}; GRANT {rights} ON {table} TO {APP_ROLE}"))
        c.execute(text(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {APP_ROLE}"))
        for table in ("audit_log", "policy_versions"):
            c.exec_driver_sql(_APPEND_ONLY.format(table=table))
        c.exec_driver_sql(_PURGE.replace("%", "%%"))
        c.execute(
            text(
                f"REVOKE ALL ON FUNCTION sentinel_purge(integer) FROM PUBLIC; GRANT EXECUTE ON FUNCTION sentinel_purge(integer) TO {APP_ROLE}"
            )
        )
    with Session(engine) as db:
        added = seed_policies(db)
        db.commit()
    engine.dispose()
    print(f"Database is up to date ({added} built-in policies added)")


def _env(name: str) -> str:
    from .config import ROOT

    value = os.environ.get(name)
    if value is None and (ROOT / ".env").exists():
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{name}="):
                value = line.partition("=")[2].strip()
    if not value:
        sys.exit(f"{name} is not set. Run: python scripts/setup_env.py")
    return value


def cmd_migrate(_: argparse.Namespace) -> None:
    password = make_url(_env("SENTINEL_DATABASE_URL")).password
    if not password:
        sys.exit("SENTINEL_DATABASE_URL has no password for the application role")
    migrate(_env("SENTINEL_OWNER_DATABASE_URL"), password)


def cmd_create_user(args: argparse.Namespace) -> None:
    from .db import session_factory
    from .errors import ApiError
    from .models import User
    from .security import check_password_rules, hash_password
    from .services.audit import record

    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass.getpass(f"Password for {args.username}: ")
    if not args.password_stdin and getpass.getpass("Repeat it: ") != password:
        sys.exit("The passwords do not match")
    try:
        check_password_rules(password, args.username)
    except ApiError as e:
        sys.exit(e.message)
    with session_factory()() as db:
        if db.scalar(select(User).where(User.username == args.username)):
            sys.exit(f"User {args.username} already exists")
        db.add(User(username=args.username, password_hash=hash_password(password), role=args.role))
        record(db, "cli", "user.created", args.username, {"role": args.role})
        db.commit()
    print(f"Created {args.role} {args.username}")


def cmd_register_demo(_: argparse.Namespace) -> None:
    from .config import ROOT, get_settings
    from .db import session_factory
    from .demo import register

    if get_settings().env == "production":
        sys.exit("The demo application is not meant for production")
    target = ROOT / ".secrets" / "demo.env"
    try:
        target.parent.mkdir(exist_ok=True)
        target.touch()
    except OSError:  # The container has a read-only file system.
        with session_factory()() as db:
            key = register(db)
        print("Registered the demo application. Older demo keys no longer work. This key is shown only once:")
        print(f"SENTINEL_API_KEY={key}")
        return
    with session_factory()() as db:
        key = register(db)
    target.write_text(f"SENTINEL_API_KEY={key}\n", encoding="utf-8")
    print(f"Registered the demo application. Its API key is in {target.relative_to(ROOT).as_posix()}, older demo keys no longer work")


def cmd_purge(_: argparse.Namespace) -> None:
    from .db import session_factory
    from .services.runtime import runtime

    with session_factory()() as db:
        days = runtime.get(db).settings.retention_days
        removed = db.scalar(text("SELECT sentinel_purge(:d)"), {"d": days})
        db.commit()
    print(f"Removed {removed} events older than {days} days")


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel AI administration")
    sub = parser.add_subparsers(required=True)
    sub.add_parser("migrate", help="Create or update tables, database rights and built-in policies").set_defaults(run=cmd_migrate)
    user = sub.add_parser("create-user", help="Create a dashboard user")
    user.add_argument("username")
    user.add_argument("--role", choices=["viewer", "analyst", "admin"], default="admin")
    user.add_argument("--password-stdin", action="store_true", help="Read the password from standard input")
    user.set_defaults(run=cmd_create_user)
    sub.add_parser("register-demo", help="Register the example application with its agent, tools and an API key").set_defaults(
        run=cmd_register_demo
    )
    sub.add_parser("purge", help="Delete events past the retention period").set_defaults(run=cmd_purge)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
