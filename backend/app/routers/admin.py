"""Admin-only protected endpoints with server-side RBAC and audit logging."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request

from app.config import get_settings
from app.database import get_db, log_security_event
from app.security import require_admin

router = APIRouter(prefix="/api/admin", tags=["Admin Security"])


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    admin_user: dict = Depends(require_admin),
    request: Request = None,
    db=Depends(get_db),
):
    log_security_event(
        db,
        "admin_viewed_audit_logs",
        admin_user["id"],
        f"Viewed up to {limit} security events.",
        request.client.host if request and request.client else None,
    )
    events = []
    for doc in db["security_events"].find().sort("created_at", -1).limit(limit):
        doc["id"] = str(doc.pop("_id"))
        events.append(doc)
    return {"events": events, "count": len(events)}


@router.get("/users")
def list_users_summary(
    admin_user: dict = Depends(require_admin),
    request: Request = None,
    db=Depends(get_db),
):
    """List user metadata only (never password hashes, tokens, or private scan/document contents)."""
    log_security_event(
        db,
        "admin_viewed_users",
        admin_user["id"],
        "Listed user summary metadata.",
        request.client.host if request and request.client else None,
    )
    users = []
    for u in db["users"].find({}, {"password_hash": 0, "email_verify_hash": 0, "reset_token_hash": 0}).limit(100):
        users.append(
            {
                "id": str(u["_id"]),
                "email": u.get("email"),
                "full_name": u.get("full_name"),
                "role": u.get("role", "user"),
                "email_verified": u.get("email_verified", False),
                "created_at": u.get("created_at"),
            }
        )
    return {"users": users, "total": len(users)}


@router.post("/retention-cleanup")
def run_retention_cleanup(
    admin_user: dict = Depends(require_admin),
    request: Request = None,
    db=Depends(get_db),
):
    """Purge records older than configured DATA_RETENTION_DAYS."""
    settings = get_settings()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=settings.DATA_RETENTION_DAYS)).isoformat()
    purged = {
        "scan_history": db["scan_history"].delete_many({"created_at": {"$lt": cutoff}}).deleted_count,
        "fraud_reports": db["fraud_reports"].delete_many({"created_at": {"$lt": cutoff}}).deleted_count,
        "investigations": db["investigations"].delete_many({"created_at": {"$lt": cutoff}}).deleted_count,
        "user_sessions": db["user_sessions"].delete_many({"expires_at": {"$lt": cutoff}}).deleted_count,
    }
    log_security_event(
        db,
        "admin_retention_cleanup",
        admin_user["id"],
        f"Retention cleanup ({settings.DATA_RETENTION_DAYS}d): {purged}",
        request.client.host if request and request.client else None,
    )
    return {"status": "completed", "retention_days": settings.DATA_RETENTION_DAYS, "purged": purged}
