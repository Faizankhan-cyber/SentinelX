"""Tests for JWT authentication, refresh flow, password hashing, and RBAC."""

from datetime import timedelta
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.auth import create_access_token, hash_password, verify_password
from app.models import User


def test_password_hashing_and_long_secret_support():
    hashed = hash_password("admin123")
    assert hashed.startswith("$2")
    assert verify_password("admin123", hashed) is True
    assert verify_password("wrong-password", hashed) is False

    # Passwords longer than 72 bytes should hash and verify cleanly under bcrypt 5.x
    long_secret = "x" * 100
    long_hash = hash_password(long_secret)
    assert verify_password(long_secret, long_hash) is True


def test_login_success_and_me_endpoint(client: TestClient):
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "ADMIN@SENTINELX.IO", "password": "admin123"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["token_type"] == "bearer"
    assert data["expires_in"] > 0
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["user"]["email"] == "admin@sentinelx.io"
    assert data["user"]["role"] == "admin"

    me = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {data['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["email"] == "admin@sentinelx.io"
    assert me.json()["role"] == "admin"


def test_login_failures_and_validation(client: TestClient):
    bad_pw = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelx.io", "password": "incorrect"},
    )
    assert bad_pw.status_code == 401

    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@sentinelx.io", "password": "password123"},
    )
    assert unknown_user.status_code == 401

    bad_format = client.post(
        "/api/v1/auth/login",
        json={"email": "not-an-email", "password": "admin123"},
    )
    assert bad_format.status_code == 422


def test_refresh_token_flow_and_token_type_isolation(client: TestClient):
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@sentinelx.io", "password": "analyst123"},
    )
    assert login_res.status_code == 200
    tokens = login_res.json()

    # Access token cannot be used on refresh endpoint
    wrong_use_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["access_token"]},
    )
    assert wrong_use_refresh.status_code == 401

    # Refresh token cannot be used directly as a Bearer access token
    wrong_use_access = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )
    assert wrong_use_access.status_code == 401

    # Valid refresh token issues fresh token bundle
    refresh_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refresh_res.status_code == 200
    refreshed = refresh_res.json()
    assert refreshed["user"]["email"] == "analyst@sentinelx.io"
    assert refreshed["access_token"]
    assert client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {refreshed['access_token']}"},
    ).status_code == 200


def test_expired_and_inactive_user_tokens_rejected(client: TestClient, db_session: Session):
    user = db_session.query(User).filter(User.email == "viewer@sentinelx.io").first()
    assert user is not None

    expired_token = create_access_token(user, expires_delta=timedelta(seconds=-5))
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"}).status_code
        == 401
    )

    valid_token = create_access_token(user)
    user.is_active = False
    db_session.commit()

    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {valid_token}"}).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "viewer@sentinelx.io", "password": "viewer123"},
        ).status_code
        == 401
    )


def test_role_based_access_control(
    client: TestClient,
    admin_headers: dict[str, str],
    analyst_headers: dict[str, str],
    viewer_headers: dict[str, str],
):
    incidents = client.get("/api/v1/incidents", headers=viewer_headers)
    assert incidents.status_code == 200
    incident_id = incidents.json()["items"][0]["id"]

    # Viewer is strictly read-only
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            headers=viewer_headers,
            json={"status": "investigating"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/incidents/{incident_id}/analyze",
            headers=viewer_headers,
        ).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/incidents/{incident_id}", headers=viewer_headers).status_code
        == 403
    )

    # Analyst can investigate and update, but cannot delete
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            headers=analyst_headers,
            json={"status": "resolved"},
        ).status_code
        == 200
    )
    assert (
        client.delete(f"/api/v1/incidents/{incident_id}", headers=analyst_headers).status_code
        == 403
    )

    # Admin can delete
    assert (
        client.delete(f"/api/v1/incidents/{incident_id}", headers=admin_headers).status_code
        == 200
    )
