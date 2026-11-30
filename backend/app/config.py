"""Application configuration loaded from environment variables via pydantic-settings."""

import os
from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_PATH = (
    "/tmp/sentinelx.db"
    if os.environ.get("VERCEL")
    else (BACKEND_DIR / "sentinelx.db").as_posix()
)


class Settings(BaseSettings):
    """Runtime settings for SentinelX backend."""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SentinelX Security API"
    app_version: str = "2.0.0"
    environment: str = "development"

    database_url: str = f"sqlite:///{DEFAULT_SQLITE_PATH}"

    jwt_secret_key: str = "sentinelx-dev-jwt-secret-change-before-production"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    refresh_token_expire_days: int = 7

    cors_origins: str = "http://localhost:3000"
    auto_seed: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
