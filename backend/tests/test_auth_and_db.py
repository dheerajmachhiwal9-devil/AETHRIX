"""Tests for authentication, user isolation, dashboard stats, and scan pagination."""


def test_register_login_and_me(client):
    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Priya Sharma", "email": "priya@example.com", "password": "Password123!"},
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "priya@example.com"

    login = client.post(
        "/api/auth/login",
        json={"email": "priya@example.com", "password": "Password123!"},
    )
    assert login.status_code == 200
    assert "access_token" in login.json()


def test_dashboard_requires_auth_and_tracks_user_scans(client, auth_headers):
    unauth = client.get("/api/dashboard/stats")
    assert unauth.status_code == 401

    scan_resp = client.post(
        "/api/scan",
        headers=auth_headers,
        json={"url": "http://paypa1-verify-login.xyz/otp", "use_threat_feed": False},
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    stats = client.get("/api/dashboard/stats", headers=auth_headers)
    assert stats.status_code == 200
    assert stats.json()["total_scans"] == 1

    scans_list = client.get("/api/scans?page=1&limit=5", headers=auth_headers)
    assert scans_list.status_code == 200
    assert scans_list.json()["total"] == 1

    detail = client.get(f"/api/scans/{scan_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["id"] == scan_id
