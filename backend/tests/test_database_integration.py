"""Database integration tests covering CRUD, ownership isolation, duplicate email, and DB outage."""

from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError

from app.database import get_db
from app.main import app


def test_duplicate_email_registration_blocked(client):
    payload = {"full_name": "First User", "email": "dup@aethrix.dev", "password": "StrongPassword123!"}
    assert client.post("/api/auth/register", json=payload).status_code == 201
    dup = client.post("/api/auth/register", json=payload)
    assert dup.status_code == 409


def test_crud_and_cross_user_isolation_for_scans_fraud_and_investigations(client, mock_db, auth_headers):
    # Verify password is never stored in plaintext
    user_doc = mock_db["users"].find_one({"email": "analyst@aethrix.dev"})
    assert user_doc["password_hash"].startswith("$argon2id$")

    # 1. Save scan
    scan_res = client.post(
        "/api/scan",
        headers=auth_headers,
        json={"url": "http://sbi-kyc-alert.xyz/login", "use_threat_feed": False},
    )
    assert scan_res.status_code == 201
    scan_id = scan_res.json()["id"]

    # 2. Save fraud report
    fraud_res = client.post(
        "/api/fraud/analyze",
        headers=auth_headers,
        json={"category": "upi_financial", "message_text": "Scan QR code and enter UPI PIN to get Rs 2000 refund."},
    )
    assert fraud_res.status_code == 201
    fraud_id = fraud_res.json()["id"]

    # 3. Save investigation
    inv_res = client.post(
        "/api/investigate",
        headers=auth_headers,
        json={"indicator_type": "url", "subject": "http://sbi-kyc-alert.xyz/login"},
    )
    assert inv_res.status_code == 200
    inv_id = inv_res.json()["id"]

    # 4. Retrieve user-specific records
    assert client.get("/api/scans", headers=auth_headers).json()["total"] == 1
    assert client.get("/api/fraud/reports", headers=auth_headers).json()["total"] == 1
    assert client.get("/api/investigations", headers=auth_headers).json()["total"] == 1

    # 5. Cross-user isolation
    other_reg = client.post(
        "/api/auth/register",
        json={"full_name": "Other User", "email": "other@aethrix.dev", "password": "StrongPassword123!"},
    )
    other_headers = {"Authorization": f"Bearer {other_reg.json()['access_token']}"}
    assert client.get("/api/scans", headers=other_headers).json()["total"] == 0
    assert client.get("/api/fraud/reports", headers=other_headers).json()["total"] == 0
    assert client.delete(f"/api/fraud/reports/{fraud_id}", headers=other_headers).status_code == 404
    assert client.delete(f"/api/investigations/{inv_id}", headers=other_headers).status_code == 404

    # 6. Owner can delete their own records
    assert client.delete(f"/api/scans/{scan_id}", headers=auth_headers).status_code == 200
    assert client.delete(f"/api/fraud/reports/{fraud_id}", headers=auth_headers).status_code == 200
    assert client.delete(f"/api/investigations/{inv_id}", headers=auth_headers).status_code == 200
    assert client.get("/api/fraud/reports", headers=auth_headers).json()["total"] == 0


def test_database_unavailable_returns_safe_503(monkeypatch):
    class FailingCollection:
        def find_one(self, *args, **kwargs):
            raise ServerSelectionTimeoutError("Simulated MongoDB Atlas unreachable")

    class FailingDB:
        def __getitem__(self, name):
            return FailingCollection()

    app.dependency_overrides[get_db] = lambda: FailingDB()
    try:
        with TestClient(app, raise_server_exceptions=False) as tc:
            resp = tc.post(
                "/api/auth/login",
                json={"email": "analyst@aethrix.dev", "password": "Password123!"},
            )
            assert resp.status_code == 503
            assert "Database service is temporarily unavailable" in resp.json()["detail"]
            assert "mongodb+srv://" not in resp.text
    finally:
        app.dependency_overrides.clear()
