import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text

from app.bootstrap import bootstrap_defaults
from app.database import create_db_and_tables, engine
from app.limiter import limiter
from app.routes import (
    agent,
    alerts,
    audit_logs,
    auth,
    dashboard,
    endpoints,
    incidents,
    organizations,
    uam,
    users,
)
from app.routes.events import router as events_router
from app.routes.policies import router as policies_router
from app.security import validate_secret_key


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_secret_key()
    create_db_and_tables()
    bootstrap_defaults()
    yield


app = FastAPI(
    title="ZPLUS DLP API",
    description=(
        "Hybrid Data Loss Prevention and "
        "User Activity Monitoring Platform"
    ),
    version="0.2.0",
    lifespan=lifespan,
)

cors_origins_env = os.getenv(
    "ZPLUS_CORS_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
)
cors_origins = [origin.strip() for origin in cors_origins_env.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)
app.include_router(organizations.router)
app.include_router(users.router)
app.include_router(auth.router)
app.include_router(endpoints.router)
app.include_router(policies_router)
app.include_router(events_router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(audit_logs.router)
app.include_router(dashboard.router)
app.include_router(uam.router)
app.include_router(agent.router)


@app.get("/")
def home():
    return {
        "project": "ZPLUS DLP",
        "message": "Backend API is running.",
        "version": "0.2.0",
        "status": "running",
    }


@app.get("/health")
def health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "service": "ZPLUS DLP API",
            "status": "healthy",
            "database": "connected",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except Exception:
        raise HTTPException(
            status_code=503,
            detail={
                "service": "ZPLUS DLP API",
                "status": "unhealthy",
                "database": "unavailable",
            },
        )
