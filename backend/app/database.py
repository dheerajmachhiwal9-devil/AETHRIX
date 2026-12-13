"""MongoDB Atlas / PyMongo connection, TLS enforcement, NoSQL injection guards, and audit logging."""

import os
from datetime import datetime, timezone
from typing import Any, Optional

from bson import ObjectId
from fastapi import HTTPException, status
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.config import get_settings

_client: Optional[MongoClient] = None
_db_override: Optional[Database] = None
_dev_fallback_db: Optional[Database] = None


def set_db_for_testing(db: Optional[Database]) -> None:
    """Override the database instance (used exclusively by automated tests)."""
    global _db_override
    _db_override = db


def sanitize_nosql_input(value: Any) -> Any:
    """Reject MongoDB operator injection ($gt, $ne, $where, etc.) in user-supplied values."""
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).startswith("$"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid input: operator keys are not permitted.",
                )
            sanitize_nosql_input(v)
    elif isinstance(value, list):
        for item in value:
            sanitize_nosql_input(item)
    return value


def parse_object_id(raw_id: str, label: str = "id") -> ObjectId:
    """Safely validate and parse a MongoDB ObjectId."""
    if not isinstance(raw_id, str) or not ObjectId.is_valid(raw_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {label} format.",
        )
    return ObjectId(raw_id)


def get_mongo_client() -> MongoClient:
    """Return a singleton MongoClient configured with timeouts and TLS when required."""
    global _client
    if _client is None:
        settings = get_settings()
        uri = settings.MONGODB_URI
        kwargs: dict = {
            "serverSelectionTimeoutMS": 5000,
            "connectTimeoutMS": 5000,
        }
        if settings.MONGODB_TLS_REQUIRED or uri.startswith("mongodb+srv://") or "mongodb.net" in uri:
            kwargs["tls"] = True
        _client = MongoClient(uri, **kwargs)
    return _client


def _get_dev_fallback_db() -> Database:
    """Return an in-memory mongomock DB for local development when MongoDB is not configured."""
    global _dev_fallback_db
    if _dev_fallback_db is None:
        try:
            import mongomock
        except ImportError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database is not connected. Set MONGO_URI (MongoDB Atlas) in environment variables.",
            ) from exc

        client = mongomock.MongoClient()
        _dev_fallback_db = client[get_settings().MONGODB_DB_NAME]
        init_indexes(_dev_fallback_db)
    return _dev_fallback_db


def get_db() -> Database:
    """Return active MongoDB database, or built-in ephemeral store when no MONGO_URI is configured."""
    if _db_override is not None:
        return _db_override

    if _dev_fallback_db is not None:
        return _dev_fallback_db

    settings = get_settings()
    if not settings.mongo_configured:
        return _get_dev_fallback_db()

    try:
        client = get_mongo_client()
        client.admin.command("ping")
        return client[settings.MONGODB_DB_NAME]
    except PyMongoError as exc:
        if not settings.is_production:
            return _get_dev_fallback_db()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection unavailable. Verify MONGO_URI and Atlas Network Access (0.0.0.0/0).",
        ) from exc


def init_indexes(db: Optional[Database] = None) -> None:
    """Create required MongoDB indexes for security, ownership queries, and uniqueness."""
    target_db = db if db is not None else get_db()
    target_db["users"].create_index([("email", ASCENDING)], unique=True)
    target_db["user_sessions"].create_index([("token_id", ASCENDING)], unique=True)
    target_db["user_sessions"].create_index([("user_id", ASCENDING), ("revoked", ASCENDING)])
    target_db["scan_history"].create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    target_db["fraud_reports"].create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    target_db["investigations"].create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    target_db["security_events"].create_index([("created_at", DESCENDING)])
    target_db["security_events"].create_index([("user_id", ASCENDING), ("event_type", ASCENDING)])
    target_db["incident_reports"].create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    target_db["threat_indicators"].create_index([("user_id", ASCENDING), ("value", ASCENDING)])
    target_db["threat_campaigns"].create_index([("campaign_id", ASCENDING)], unique=True)
    target_db["reports"].create_index([("report_id", ASCENDING)], unique=True)
    target_db["reports"].create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])


def log_security_event(
    db: Database,
    event_type: str,
    user_id: Optional[str] = None,
    detail: str = "",
    ip_address: Optional[str] = None,
    severity: str = "info",
) -> None:
    """Record a safe security audit event (never logs passwords, tokens, or API keys)."""
    try:
        db["security_events"].insert_one(
            {
                "event_type": event_type,
                "user_id": user_id,
                "detail": str(detail)[:300],
                "ip_address": ip_address,
                "severity": severity,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
    except Exception:
        pass


def check_db_health() -> dict:
    """Ping MongoDB and report connection & TLS status without leaking credentials."""
    settings = get_settings()
    uri = settings.MONGODB_URI
    uri_scheme = uri.split("://")[0] if "://" in uri else "invalid"
    tls_enabled = settings.MONGODB_TLS_REQUIRED or uri.startswith("mongodb+srv://") or "mongodb.net" in uri
    if _db_override is not None:
        return {"connected": True, "mode": "test_override", "tls_enabled": tls_enabled}
    if _dev_fallback_db is not None:
        return {"connected": True, "mode": "demo_ephemeral", "tls_enabled": False}
    if not settings.mongo_configured:
        _get_dev_fallback_db()
        return {"connected": True, "mode": "demo_ephemeral (no_mongodb_uri)", "tls_enabled": False}
    try:
        client = get_mongo_client()
        client.admin.command("ping")
        return {"connected": True, "mode": "mongodb", "tls_enabled": tls_enabled, "uri_scheme": uri_scheme}
    except Exception as exc:
        if not settings.is_production:
            try:
                _get_dev_fallback_db()
                return {
                    "connected": True,
                    "mode": "demo_ephemeral (mongodb_unreachable_fallback)",
                    "tls_enabled": False,
                    "atlas_error": str(type(exc).__name__),
                    "uri_scheme": uri_scheme,
                }
            except Exception:
                pass
        return {
            "connected": False,
            "mode": "mongodb",
            "tls_enabled": tls_enabled,
            "uri_scheme": uri_scheme,
            "error": str(type(exc).__name__),
        }
