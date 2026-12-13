"""Pytest fixtures using mongomock for isolated database testing."""

import mongomock
import pytest
from fastapi.testclient import TestClient

from app.database import init_indexes, set_db_for_testing
from app.main import app


@pytest.fixture()
def mock_db():
    client = mongomock.MongoClient()
    db = client["aethrix_test_db"]
    init_indexes(db)
    set_db_for_testing(db)
    yield db
    set_db_for_testing(None)


@pytest.fixture()
def client(mock_db):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers(client):
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Test Analyst",
            "email": "analyst@aethrix.dev",
            "password": "StrongPassword123!",
        },
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
