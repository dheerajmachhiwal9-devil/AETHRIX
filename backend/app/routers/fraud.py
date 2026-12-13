"""UPI/Financial Fraud, Digital Arrest, and Investment Scam endpoints with CRUD & ownership checks."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.database import get_db, parse_object_id, sanitize_nosql_input
from app.models.schemas import FraudAnalyzeRequest
from app.security import RateLimiter, get_current_user
from app.services.fraud_analyzer import analyze_fraud_text

router = APIRouter(prefix="/api/fraud", tags=["Fraud Intelligence"])
fraud_limiter = RateLimiter(max_requests=30, window_seconds=60)


@router.post("/analyze", status_code=status.HTTP_201_CREATED, dependencies=[Depends(fraud_limiter)])
def analyze_fraud(payload: FraudAnalyzeRequest, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    result = analyze_fraud_text(
        message_text=payload.message_text,
        category=payload.category,
        sender_info=payload.sender_info,
        amount_mentioned=payload.amount_mentioned,
    )

    doc = {
        "user_id": current_user["id"],
        "message_preview": payload.message_text[:300],
        **result,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    res = db["fraud_reports"].insert_one(doc)
    return {"id": str(res.inserted_id), **result}


@router.get("/reports")
def list_fraud_reports(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=10, ge=1, le=50),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    uid = current_user["id"]
    total = db["fraud_reports"].count_documents({"user_id": uid})
    skip = (page - 1) * limit
    cursor = db["fraud_reports"].find({"user_id": uid}).sort("created_at", -1).skip(skip).limit(limit)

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


@router.delete("/reports/{report_id}")
def delete_fraud_report(report_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    oid = parse_object_id(report_id, "report_id")
    res = db["fraud_reports"].delete_one({"_id": oid, "user_id": current_user["id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Fraud report not found.")
    return {"status": "deleted", "id": report_id}
