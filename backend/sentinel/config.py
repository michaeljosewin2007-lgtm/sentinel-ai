"""Process configuration from environment variables (prefix SENTINEL_) or the project's .env file."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=ROOT / ".env", extra="ignore")

    env: Literal["development", "production", "test"] = "development"
    secret_key: SecretStr
    database_url: SecretStr
    db_pool_size: int = Field(8, ge=1, le=50)

    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    cookie_secure: bool = True
    session_hours: int = Field(8, ge=1, le=72)
    session_idle_minutes: int = Field(60, ge=5, le=1440)
    elevation_minutes: int = Field(15, ge=1, le=120)

    max_body_bytes: int = Field(1_000_000, ge=10_000)
    max_upload_bytes: int = Field(5_000_000, ge=10_000)
    max_inspect_chars: int = Field(200_000, ge=1_000)
    rate_limit_per_minute: int = Field(600, ge=1)
    login_attempts: int = Field(8, ge=1)

    classifier: Literal["none", "ollama"] = "none"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:4b-instruct"
    ollama_allow_remote: bool = False

    static_dir: Path | None = ROOT / "frontend" / "dist"

    @model_validator(mode="after")
    def _safe(self) -> Settings:
        key = self.secret_key.get_secret_value()
        if len(key) < 32 or key.startswith("replace-"):
            raise ValueError("SENTINEL_SECRET_KEY must be at least 32 random characters. Run scripts/setup_env.py")
        if self.env == "production" and not self.cookie_secure:
            raise ValueError("SENTINEL_COOKIE_SECURE must be true in production")
        host = urlsplit(self.ollama_url).hostname
        if self.classifier == "ollama" and host not in ("127.0.0.1", "localhost", "::1") and not self.ollama_allow_remote:
            raise ValueError(
                "The classifier would send content to another machine. Set SENTINEL_OLLAMA_ALLOW_REMOTE=true if you accept that"
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
