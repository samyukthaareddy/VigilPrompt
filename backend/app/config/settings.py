"""Runtime configuration, read from VIGIL_* environment variables or a local .env file."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]
DEV_SECRET = "development-only-secret-change-me"  # noqa: S105 - refused in production below


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIGIL_", env_file=ROOT / ".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    # SQLite keeps local runs light. Compose and CI use PostgreSQL.
    database_url: str = f"sqlite:///{(ROOT / 'var' / 'vigilprompt.db').as_posix()}"
    # Keys the HMACs for API keys, fingerprints, grants and the audit chain.
    secret_key: SecretStr = SecretStr(DEV_SECRET)
    # A Fernet key. Reversible tokenization stays off while this is unset.
    vault_key: SecretStr | None = None

    provider: Literal["mock", "ollama", "openai_compatible"] = "mock"
    provider_base_url: str = "http://127.0.0.1:11434"
    provider_api_key: SecretStr | None = None
    provider_model: str = "qwen3.5:4b"
    provider_timeout_seconds: float = 60.0

    # Detection layers. None of these can grant authority, so losing one never opens access.
    ner_enabled: bool = True
    ml_enabled: bool = True
    transformer_model: str | None = None
    llm_detector_enabled: bool = False

    approval_ttl_minutes: int = 30
    event_retention_days: int = 30
    max_content_chars: int = 200_000
    max_body_bytes: int = 2_000_000
    rate_limit_per_minute: int = 300
    cors_origins: list[str] = ["http://localhost:5410", "http://127.0.0.1:5410"]
    otel_endpoint: str | None = None
    log_level: str = "INFO"

    @model_validator(mode="after")
    def _refuse_weak_production_secret(self) -> Self:
        secret = self.secret_key.get_secret_value()
        if self.environment == "production" and (secret == DEV_SECRET or len(secret) < 32):
            raise ValueError("VIGIL_SECRET_KEY must be a unique value of 32+ characters")
        return self

    @property
    def uses_dev_secret(self) -> bool:
        return self.secret == DEV_SECRET

    @property
    def secret(self) -> str:
        return self.secret_key.get_secret_value()


@lru_cache
def get_settings() -> Settings:
    return Settings()
