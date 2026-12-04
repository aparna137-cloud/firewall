"""Tests for Module A: Authentication, Password Validation, Reset, Sessions, and Profile."""

from tests.conftest import register_and_login


def test_register_password_validation_and_login_flow(client):
    too_short = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob",
            "email": "bob@test.com",
            "password": "weak",
            "organization_name": "BobOrg",
        },
    )
    assert too_short.status_code == 422

    weak = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob",
            "email": "bob@test.com",
            "password": "weakpassword",
            "organization_name": "BobOrg",
        },
    )
    assert weak.status_code == 400
    assert "uppercase" in weak.json()["detail"].lower()

    reg = register_and_login(client, "alice@test.com")
    token = reg["access_token"]

    # Profile read
    profile = client.get("/api/profile", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200
    assert profile.json()["user"]["email"] == "alice@test.com"
    assert len(profile.json()["active_sessions"]) == 1

    # Logout revokes session
    out = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200
    after = client.get("/api/profile", headers={"Authorization": f"Bearer {token}"})
    assert after.status_code == 401


def test_forgot_and_reset_password_and_profile_updates(client):
    reg = register_and_login(client, "owner@test.com")
    token = reg["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Update profile & security settings
    upd = client.put("/api/profile", json={"full_name": "Alice Updated", "organization_name": "Acme Pro"}, headers=headers)
    assert upd.status_code == 200
    assert upd.json()["user"]["full_name"] == "Alice Updated"
    assert upd.json()["user"]["organization"]["name"] == "Acme Pro"

    sec = client.put(
        "/api/profile/security",
        json={"two_factor_enabled": True, "session_timeout_minutes": 120},
        headers=headers,
    )
    assert sec.status_code == 200
    assert sec.json()["user"]["two_factor_enabled"] is True

    # Forgot + reset password
    forgot = client.post("/api/auth/forgot-password", json={"email": "owner@test.com"})
    assert forgot.status_code == 200
    reset_token = forgot.json()["dev_reset_token"]

    reset = client.post(
        "/api/auth/reset-password",
        json={
            "email": "owner@test.com",
            "reset_token": reset_token,
            "new_password": "NewStrongPassword!456",
        },
    )
    assert reset.status_code == 200

    # Old session should be revoked after password reset
    revoked = client.get("/api/profile", headers=headers)
    assert revoked.status_code == 401

    # New password works
    login_res = client.post(
        "/api/auth/login",
        json={"email": "owner@test.com", "password": "NewStrongPassword!456"},
    )
    assert login_res.status_code == 200
