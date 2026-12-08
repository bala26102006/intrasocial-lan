"""Centralized configuration for IntraSocial."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _load_or_create_secret(env_var: str, filename: str) -> str:
    """Load a secret from env or persist a generated one in the data directory."""
    env_val = os.getenv(env_var, "").strip()
    if env_val:
        return env_val

    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    secret_file = data_dir / filename
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment variables."""

    api_host: str = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("INTRASOCIAL_API_PORT", "8080"))
    ui_host: str = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port: int = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    api_base_url: str = os.getenv("INTRASOCIAL_API_URL", "http://127.0.0.1:8080").rstrip("/")
    db_path: Path = Path(os.getenv("INTRASOCIAL_DB_PATH", str(BASE_DIR / "data" / "intrasocial.db")))
    token_ttl_seconds: int = int(os.getenv("INTRASOCIAL_TOKEN_TTL", "86400"))
    default_page_size: int = int(os.getenv("INTRASOCIAL_PAGE_SIZE", "10"))
    token_secret: str = ""
    integration_api_key: str = ""

    def __post_init__(self) -> None:
        if not self.token_secret:
            object.__setattr__(
                self,
                "token_secret",
                _load_or_create_secret("INTRASOCIAL_TOKEN_SECRET", ".token_secret"),
            )
        if not self.integration_api_key:
            object.__setattr__(
                self,
                "integration_api_key",
                _load_or_create_secret("INTRASOCIAL_INTEGRATION_KEY", ".integration_key"),
            )


def get_settings() -> Settings:
    """Return initialized application settings."""
    return Settings()
