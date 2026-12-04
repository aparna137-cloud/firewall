"""Application configuration for SentinelWAF Backend."""

from functools import lru_cache
import os
from pydantic import BaseModel


class Settings(BaseModel):
    """Runtime settings loaded from environment variables."""

    app_name: str = "SentinelWAF API"
    deployment_mode: str = os.getenv("SENTINEL_DEPLOYMENT_MODE", "self-hosted")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./sentinelwaf.db")
    redis_url: str = os.getenv("REDIS_URL", "")
    jwt_secret: str = os.getenv("JWT_SECRET", "sentinelwaf-dev-secret-change-in-production")
    jwt_exp_minutes: int = int(os.getenv("JWT_EXP_MINUTES", "480"))
    gateway_shared_key: str = os.getenv("GATEWAY_SHARED_KEY", "sentinel-gateway-internal-key")
    cors_origins: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://localhost:8080",
        ).split(",")
        if origin.strip()
    ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
