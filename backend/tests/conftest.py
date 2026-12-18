"""Shared test fixtures for SentinelWAF backend tests using real Uvicorn + requests (no httpx needed)."""

import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import requests
import uvicorn

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["REDIS_URL"] = ""
os.environ["SENTINEL_FIREBASE_AUTO_SYNC"] = "0"
os.environ["SENTINEL_DLP_AUTO_SYNC"] = "0"
os.environ["FIREBASE_PROJECT_ID"] = ""
os.environ["FIREBASE_SERVICE_ACCOUNT_JSON"] = ""
os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = ""

from app.config import get_settings
from app.db.database import init_db, reset_memory_db
from app.main import create_app
from app.modules.rate_limit import get_rate_limiter


class LiveAppClient:
    """Thin requests wrapper matching FastAPI TestClient's HTTP interface."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.trust_env = False

    def get(self, path: str, **kwargs):
        return self.session.get(f"{self.base_url}{path}", **kwargs)

    def post(self, path: str, **kwargs):
        return self.session.post(f"{self.base_url}{path}", **kwargs)

    def put(self, path: str, **kwargs):
        return self.session.put(f"{self.base_url}{path}", **kwargs)

    def patch(self, path: str, **kwargs):
        return self.session.patch(f"{self.base_url}{path}", **kwargs)

    def delete(self, path: str, **kwargs):
        return self.session.delete(f"{self.base_url}{path}", **kwargs)

    def close(self) -> None:
        self.session.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def client():
    """Start a real Uvicorn server backed by an isolated in-memory SQLite DB."""
    get_settings.cache_clear()
    reset_memory_db()
    get_rate_limiter().reset()
    init_db("sqlite:///:memory:")
    app = create_app()

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    probe = requests.Session()
    probe.trust_env = False
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            r = probe.get(f"{base_url}/health", timeout=0.5)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.05)
    probe.close()

    live_client = LiveAppClient(base_url)
    try:
        yield live_client
    finally:
        live_client.close()
        server.should_exit = True
        thread.join(timeout=3.0)
        reset_memory_db()


def register_and_login(client: LiveAppClient, email: str = "admin@acme.test") -> dict:
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Admin",
            "email": email,
            "password": "StrongPassword!123",
            "organization_name": "Acme Security",
            "deployment_plan": "cloud",
            "seed_demo_data": False,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()
