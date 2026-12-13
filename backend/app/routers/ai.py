"""Gemini AI Investigation & Fraud Message Analysis routes with CRUD, quota, and NoSQL guards."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.config import get_settings
from app.database import get_db, log_security_event, parse_object_id, sanitize_nosql_input
from app.models.schemas import AnalyzeMessageRequest, InvestigateRequest
from app.security import RateLimiter, get_current_user
from app.services.fraud_analyzer import analyze_fraud_text
from app.services.gemini_service import run_structured_investigation

router = APIRouter(prefix="/api", tags=["Gemini AI Engine"])
ai_limiter = RateLimiter(max_requests=20, window_seconds=60)


def _enforce_daily_ai_quota(db, user_id: str) -> None:
    settings = get_settings()
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    used = db["investigations"].count_documents({"user_id": user_id, "created_at": {"$gte": since}})
    if used >= settings.GEMINI_DAILY_QUOTA_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Daily AI investigation quota ({settings.GEMINI_DAILY_QUOTA_PER_USER}) reached. Non-AI scanners remain available.",
        )


@router.post("/investigate", dependencies=[Depends(ai_limiter)])
def investigate_threat(payload: InvestigateRequest, request: Request, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    _enforce_daily_ai_quota(db, current_user["id"])

    context = dict(payload.context or {})
    if payload.scan_id:
        oid = parse_object_id(payload.scan_id, "scan_id")
        scan_doc = db["scan_history"].find_one({"_id": oid, "user_id": current_user["id"]})
        if not scan_doc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Referenced scan not found.")
        scan_doc.pop("_id", None)
        context["linked_scan"] = scan_doc

    ai_result = run_structured_investigation(
        indicator_type=payload.indicator_type,
        subject=payload.subject,
        context=context,
        question=payload.question,
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    record = {
        "user_id": current_user["id"],
        "scan_id": payload.scan_id,
        "indicator_type": payload.indicator_type,
        "subject": payload.subject,
        "question": payload.question,
        **ai_result,
        "created_at": now_iso,
    }
    res = db["investigations"].insert_one(record)
    log_security_event(db, "ai_investigation", current_user["id"], f"type={payload.indicator_type}", request.client.host if request.client else None)
    return {"id": str(res.inserted_id), "created_at": now_iso, **ai_result}


@router.post("/analyze-message", dependencies=[Depends(ai_limiter)])
def analyze_message(payload: AnalyzeMessageRequest, request: Request, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    _enforce_daily_ai_quota(db, current_user["id"])

    heuristic_fraud = analyze_fraud_text(payload.message_text, category="general_fraud")
    ai_result = run_structured_investigation(
        indicator_type="message",
        subject=payload.message_text[:500],
        context={
            "channel": payload.channel,
            "heuristic_fraud_findings": heuristic_fraud,
        },
        question="Analyze this SMS/Email/WhatsApp message for phishing, urgency, impersonation, payment traps, or OTP requests.",
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    record = {
        "user_id": current_user["id"],
        "indicator_type": "message",
        "subject": payload.message_text[:500],
        "channel": payload.channel,
        "heuristic_findings": heuristic_fraud,
        **ai_result,
        "created_at": now_iso,
    }
    res = db["investigations"].insert_one(record)
    return {
        "id": str(res.inserted_id),
        "heuristic_analysis": heuristic_fraud,
        **ai_result,
        "created_at": now_iso,
    }


@router.get("/investigations")
def list_investigations(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=10, ge=1, le=50),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    uid = current_user["id"]
    total = db["investigations"].count_documents({"user_id": uid})
    skip = (page - 1) * limit
    cursor = db["investigations"].find({"user_id": uid}).sort("created_at", -1).skip(skip).limit(limit)

    items = []
    for doc in cursor:
        doc["id"] = str(doc.pop("_id"))
        items.append(doc)

    return {
        "items": items,
        "page": page,
        "limit": limit,
        "total": total,
        "total_pages": max(1, (total + limit - 1) // limit),
    }


@router.delete("/investigations/{investigation_id}")
def delete_investigation(investigation_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    oid = parse_object_id(investigation_id, "investigation_id")
    res = db["investigations"].delete_one({"_id": oid, "user_id": current_user["id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation record not found.")
    return {"status": "deleted", "id": investigation_id}
