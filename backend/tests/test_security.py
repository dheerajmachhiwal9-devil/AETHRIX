"""Comprehensive automated security test suite for AETHRIX."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.config import get_settings
from app.services.url_scanner import validate_redirect_url


def test_unauthorized_and_invalid_expired_tokens(client):
    assert client.get("/api/dashboard/stats").status_code == 401
    assert client.get("/api/security-center/status").status_code == 401

    bad_headers = {"Authorization": "Bearer invalid.jwt.token"}
    assert client.get("/api/auth/me", headers=bad_headers).status_code == 401

    settings = get_settings()
    expired_payload = {
        "sub": "000000000000000000000001",
        "email": "x@y.com",
        "role": "user",
        "sid": "abc",
        "type": "access",
        "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
    }
    expired_token = jwt.encode(expired_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"}).status_code == 401


def test_refresh_rotation_and_reuse_revocation(client):
    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Rotate User", "email": "rotate@aethrix.dev", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    refresh_1 = reg.json()["refresh_token"]

    ref_resp = client.post("/api/auth/refresh", json={"refresh_token": refresh_1})
    assert ref_resp.status_code == 200
    refresh_2 = ref_resp.json()["refresh_token"]
    access_2 = ref_resp.json()["access_token"]
    assert refresh_2 != refresh_1

    # Reusing refresh_1 must fail and revoke all sessions
    reuse_resp = client.post("/api/auth/refresh", json={"refresh_token": refresh_1})
    assert reuse_resp.status_code == 401

    # access_2 should now be rejected because its session was revoked on reuse
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_2}"}).status_code == 401


def test_idor_cross_user_isolation(client, auth_headers):
    # User A creates a scan
    scan_a = client.post(
        "/api/scan",
        headers=auth_headers,
        json={"url": "http://example-phish-test.xyz/login", "use_threat_feed": False},
    )
    assert scan_a.status_code == 201
    scan_id = scan_a.json()["id"]

    # Register User B
    reg_b = client.post(
        "/api/auth/register",
        json={"full_name": "User B", "email": "userb@aethrix.dev", "password": "StrongPassword123!"},
    )
    headers_b = {"Authorization": f"Bearer {reg_b.json()['access_token']}"}

    # User B cannot read or delete User A's scan
    assert client.get(f"/api/scans/{scan_id}", headers=headers_b).status_code == 404
    assert client.delete(f"/api/scans/{scan_id}", headers=headers_b).status_code == 404


def test_brute_force_login_lockout(client):
    client.post(
        "/api/auth/register",
        json={"full_name": "Lock User", "email": "lock@aethrix.dev", "password": "CorrectPassword123!"},
    )
    for _ in range(5):
        resp = client.post("/api/auth/login", json={"email": "lock@aethrix.dev", "password": "WrongPassword!"})
        assert resp.status_code == 401

    locked_resp = client.post(
        "/api/auth/login",
        json={"email": "lock@aethrix.dev", "password": "CorrectPassword123!"},
    )
    assert locked_resp.status_code == 423


def test_nosql_injection_blocked(client, auth_headers):
    resp = client.post(
        "/api/fraud/analyze",
        headers=auth_headers,
        json={"category": "upi_financial", "message_text": "hello", "sender_info": {"$ne": ""}},
    )
    # Pydantic rejects dict in string field with 422
    assert resp.status_code in (400, 422)


def test_malicious_upload_magic_bytes_and_path_traversal(client, auth_headers):
    # Fake APK (not PK ZIP)
    fake_apk = client.post(
        "/api/apk/analyze",
        headers=auth_headers,
        files={"file": ("evil.apk", b"#!/bin/sh\nrm -rf /", "application/octet-stream")},
    )
    assert fake_apk.status_code == 400

    # Path traversal filename
    traversal = client.post(
        "/api/document/analyze",
        headers=auth_headers,
        data={"document_type": "PAN"},
        files={"file": ("../../etc/passwd.png", b"\x89PNG\r\n\x1a\nfake", "image/png")},
    )
    assert traversal.status_code == 400


def test_ssrf_cloud_metadata_and_unsafe_redirect(client, auth_headers):
    for target in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8000/api/health",
    ]:
        resp = client.post(
            "/api/scan",
            headers=auth_headers,
            json={"url": target, "use_threat_feed": False},
        )
        assert resp.status_code == 400

    with pytest.raises(ValueError):
        validate_redirect_url("http://127.0.0.1/internal")


def test_cors_security_headers_and_no_secret_leakage(client, auth_headers):
    res = client.get("/api/health", headers={"Origin": "https://evil-attacker.com"})
    assert res.status_code == 200
    assert "access-control-allow-origin" not in res.headers
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert "GEMINI_API_KEY" not in res.text

    sec = client.get("/api/security-center/status", headers=auth_headers)
    assert sec.status_code == 200
    assert "checks" in sec.json()


def test_admin_rbac_and_privacy_deletion(client, mock_db, auth_headers):
    # Regular user forbidden from admin routes
    assert client.get("/api/admin/audit-logs", headers=auth_headers).status_code == 403
    assert client.get("/api/admin/users", headers=auth_headers).status_code == 403

    # Elevate user to admin in DB and verify access
    mock_db["users"].update_one({"email": "analyst@aethrix.dev"}, {"$set": {"role": "admin"}})
    logs_res = client.get("/api/admin/audit-logs", headers=auth_headers)
    assert logs_res.status_code == 200
    assert "events" in logs_res.json()

    # Privacy deletion
    del_res = client.delete("/api/privacy/my-data", headers=auth_headers)
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"
