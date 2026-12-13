"""URL Threat Scanner endpoints with strict ownership checks, NoSQL guards, and deletion."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.database import get_db, log_security_event, parse_object_id, sanitize_nosql_input
from app.models.schemas import UrlScanRequest
from app.security import RateLimiter, get_current_user
from app.services.url_scanner import analyze_url

router = APIRouter(prefix="/api", tags=["URL Scanner"])
scan_limiter = RateLimiter(max_requests=30, window_seconds=60)


@router.post("/scan", status_code=status.HTTP_201_CREATED, dependencies=[Depends(scan_limiter)])
def scan_url(payload: UrlScanRequest, request: Request, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    try:
        result = analyze_url(payload.url, use_threat_feed=payload.use_threat_feed)
    except ValueError as exc:
        log_security_event(
            db,
            "ssrf_or_url_blocked",
            current_user["id"],
            f"Blocked URL scan: {str(exc)}",
            request.client.host if request.client else None,
            "warning",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    doc = {
        "user_id": current_user["id"],
        "submitted_url": payload.url,
        **result,
        "created_at": result["analyzed_at"],
    }
    inserted = db["scan_history"].insert_one(doc)
    scan_id = str(inserted.inserted_id)

    db["threat_indicators"].insert_one(
        {
            "user_id": current_user["id"],
            "indicator_type": "url",
            "value": result["normalized_url"],
            "hostname": result["hostname"],
            "risk_level": result["risk_level"],
            "source_scan_id": scan_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )

    return {"id": scan_id, **result}


@router.get("/scans")
def list_scans(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=10, ge=1, le=50),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    uid = current_user["id"]
    total = db["scan_history"].count_documents({"user_id": uid})
    skip = (page - 1) * limit
    cursor = db["scan_history"].find({"user_id": uid}).sort("created_at", -1).skip(skip).limit(limit)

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


@router.get("/scans/{scan_id}")
def get_scan_detail(scan_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    oid = parse_object_id(scan_id, "scan_id")
    doc = db["scan_history"].find_one({"_id": oid, "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")

    doc["id"] = str(doc.pop("_id"))
    return doc


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    oid = parse_object_id(scan_id, "scan_id")
    res = db["scan_history"].delete_one({"_id": oid, "user_id": current_user["id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return {"status": "deleted", "id": scan_id}
