
import os
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from pwdlib import PasswordHash

load_dotenv()

SECRET_KEY = os.getenv("ZPLUS_SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = 30

MIN_SECRET_KEY_LENGTH = 32

PLACEHOLDER_SECRET_KEYS = {
    "replace-with-a-long-random-secret-before-running",
    "change-me",
    "your-secret-key",
    "secret",
}

password_hash = PasswordHash.recommended()


def validate_secret_key(secret: str | None = None) -> None:
    """Validate that the JWT signing secret is configured securely."""
    if secret is None:
        secret = SECRET_KEY

    if not secret:
        raise RuntimeError("ZPLUS_SECRET_KEY is not configured.")

    if secret.strip().lower() in PLACEHOLDER_SECRET_KEYS:
        raise RuntimeError(
            "ZPLUS_SECRET_KEY must not use a placeholder value."
        )

    if len(secret) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            "ZPLUS_SECRET_KEY must be at least 32 characters long."
        )


def hash_password(password: str) -> str:
    """Hash a password before storing it."""
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Check a password against its stored hash."""
    return password_hash.verify(password, hashed_password)


def create_access_token(user_id: int, organization_id: int) -> str:
    """Create a short-lived signed access token."""
    validate_secret_key()

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "org_id": organization_id,
        "exp": expires_at,
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
