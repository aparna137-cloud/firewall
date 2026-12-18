"""Application configuration for SentinelWAF Backend."""

from functools import lru_cache
import os
from pathlib import Path
from urllib.parse import urlparse
from dotenv import dotenv_values
from pydantic import BaseModel

_ROOT_ENV_PATH = Path(__file__).resolve().parents[2] / ".env"


def _load_root_env() -> None:
    """Load root .env defaults without overriding explicit env vars or Docker-only hostnames locally."""
    if not _ROOT_ENV_PATH.is_file():
        return
    in_docker = Path("/.dockerenv").exists()
    for key, val in dotenv_values(_ROOT_ENV_PATH).items():
        if not key or val is None or val == "" or key in os.environ:
            continue
        if not in_docker and key in ("DATABASE_URL", "REDIS_URL"):
            try:
                host = urlparse(val).hostname
                if (key == "DATABASE_URL" and host == "postgres") or (key == "REDIS_URL" and host == "redis"):
                    continue
            except ValueError:
                pass
        os.environ[key] = val


_load_root_env()


class Settings(BaseModel):
    """Runtime settings loaded from environment variables."""

    app_name: str = "SentinelWAF API"
    deployment_mode: str = os.getenv("SENTINEL_DEPLOYMENT_MODE", "self-hosted")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./sentinelwaf.db")
    redis_url: str = os.getenv("REDIS_URL", "")
    jwt_secret: str = os.getenv("JWT_SECRET", "sentinelwaf-dev-secret-change-in-production")
    jwt_exp_minutes: int = int(os.getenv("JWT_EXP_MINUTES", "480"))
    gateway_shared_key: str = os.getenv("GATEWAY_SHARED_KEY", "sentinel-gateway-internal-key")
    dlp_service_url: str = os.getenv("DLP_SERVICE_URL", "http://127.0.0.1:8001").strip()
    dlp_bridge_email: str = os.getenv("DLP_BRIDGE_EMAIL", "dlp-bridge@sentinelwaf.io").strip()
    dlp_bridge_password: str = os.getenv("DLP_BRIDGE_PASSWORD", "SentinelDlpBridge#2026!")
    cors_origins: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:3000,http://localhost:5173,http://127.0.0.1:5173",
        ).split(",")
        if origin.strip()
    ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
