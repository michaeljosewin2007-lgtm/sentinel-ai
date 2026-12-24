"""Create .env with random secrets. Does nothing if .env already exists."""

import secrets
from pathlib import Path

ENV = Path(__file__).resolve().parents[1] / ".env"


def main() -> None:
    if ENV.exists():
        print(".env already exists, nothing changed")
        return
    owner, app = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    host = "127.0.0.1:5442"
    ENV.write_text(
        "# Local secrets for Sentinel AI. Never commit this file.\n"
        "SENTINEL_ENV=development\n"
        f"SENTINEL_SECRET_KEY={secrets.token_urlsafe(48)}\n"
        "# Set to true when the dashboard is served over HTTPS\n"
        "SENTINEL_COOKIE_SECURE=false\n"
        "SENTINEL_DB_PORT=5442\n"
        f"SENTINEL_DB_OWNER_PASSWORD={owner}\n"
        f"SENTINEL_DB_APP_PASSWORD={app}\n"
        f"SENTINEL_DATABASE_URL=postgresql+psycopg://sentinel_app:{app}@{host}/sentinel\n"
        "# Used by migrations only, never by the running gateway\n"
        f"SENTINEL_OWNER_DATABASE_URL=postgresql+psycopg://sentinel_owner:{owner}@{host}/sentinel\n",
        encoding="utf-8",
    )
    print(".env created with random secrets")


if __name__ == "__main__":
    main()
