"""SentinelWAF FastAPI Application Entrypoint."""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.config import get_settings
from app.db.database import init_db
from app.modules import (
    ai_assistant,
    attack_monitoring,
    audit_logs,
    auth,
    automated_response,
    dlp_bridge,
    firebase_bridge,
    firewall_settings,
    gateway_api,
    incidents,
    logging_service,
    network_discovery,
    notifications,
    reports,
    system_health,
    system_monitor,
    threat_intel_service,
    unified_security,
    web_control,
    websites,
)
from app.waf import inspect_request


class RequestSample(BaseModel):
    endpoint: str = "/"
    query: str = ""
    body: str = ""


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    system_monitor.start_background_monitor()
    firebase_bridge.start_background_firebase_sync()
    dlp_bridge.start_background_dlp_sync()
    try:
        yield
    finally:
        dlp_bridge.stop_background_dlp_sync()
        firebase_bridge.stop_background_firebase_sync()
        system_monitor.stop_background_monitor()


def create_app() -> FastAPI:
    """Create and configure the SentinelWAF FastAPI application."""
    settings = get_settings()
    init_db()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="Intelligent Web Application Firewall Backend API & Threat Analysis Engine",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/")
    def root() -> dict[str, str]:
        return {"message": "SentinelWAF API is running. Visit /docs to test."}

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "SentinelWAF", "deployment_mode": settings.deployment_mode}

    @app.post("/inspect")
    def quick_inspect(sample: RequestSample) -> dict:
        return inspect_request(sample.endpoint, sample.query, sample.body)

    app.include_router(auth.router)
    app.include_router(websites.router)
    app.include_router(firewall_settings.router)
    app.include_router(logging_service.router)
    app.include_router(reports.router)
    app.include_router(automated_response.router)
    app.include_router(gateway_api.router)
    app.include_router(ai_assistant.router)
    app.include_router(unified_security.router)
    app.include_router(web_control.router)
    app.include_router(system_monitor.router)
    app.include_router(attack_monitoring.router)
    app.include_router(incidents.router)
    app.include_router(threat_intel_service.router)
    app.include_router(network_discovery.router)
    app.include_router(notifications.router)
    app.include_router(system_health.router)
    app.include_router(audit_logs.router)
    app.include_router(firebase_bridge.router)
    app.include_router(dlp_bridge.router)

    return app


app = create_app()
