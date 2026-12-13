"""GEO SHIELD endpoints: consent-based incident reporting, map visualization, and IP intel."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.database import get_db
from app.models.schemas import IncidentCreateRequest
from app.security import RateLimiter, get_current_user
from app.services.geo_service import DEMO_SAMPLE_INCIDENTS, approximate_city_coords, lookup_ip_intelligence

router = APIRouter(prefix="/api", tags=["GEO SHIELD"])
geo_limiter = RateLimiter(max_requests=30, window_seconds=60)


@router.post("/incidents", status_code=status.HTTP_201_CREATED, dependencies=[Depends(geo_limiter)])
def create_incident(payload: IncidentCreateRequest, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    lat = None
    lng = None

    if payload.location_consent and payload.latitude is not None and payload.longitude is not None:
        # Aggregate/round coordinates to 2 decimal places (~1.1 km) for privacy
        lat = round(payload.latitude, 2)
        lng = round(payload.longitude, 2)
    else:
        approx = approximate_city_coords(payload.city)
        if approx:
            lat, lng = approx

    now_iso = datetime.now(timezone.utc).isoformat()
    doc = {
        "user_id": current_user["id"],
        "title": payload.title.strip(),
        "category": payload.category,
        "description": payload.description.strip(),
        "city": payload.city.strip(),
        "state_region": (payload.state_region or "").strip() or None,
        "latitude": lat,
        "longitude": lng,
        "location_consent": payload.location_consent,
        "data_origin": "user_report",
        "created_at": now_iso,
    }
    res = db["incident_reports"].insert_one(doc)
    doc["id"] = str(res.inserted_id)
    doc.pop("_id", None)
    return doc


@router.get("/incidents/map")
def get_incidents_map(
    city: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    include_demo: bool = Query(default=True),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    query = {"user_id": current_user["id"]}
    if city:
        query["city"] = {"$regex": city.strip(), "$options": "i"}
    if category:
        query["category"] = category.strip()

    real_reports = []
    for doc in db["incident_reports"].find(query).sort("created_at", -1).limit(100):
        real_reports.append(
            {
                "id": str(doc["_id"]),
                "title": doc.get("title"),
                "category": doc.get("category"),
                "city": doc.get("city"),
                "state_region": doc.get("state_region"),
                "latitude": doc.get("latitude"),
                "longitude": doc.get("longitude"),
                "description": doc.get("description"),
                "data_origin": "user_report",
                "created_at": doc.get("created_at"),
            }
        )

    demo_reports = []
    if include_demo:
        for item in DEMO_SAMPLE_INCIDENTS:
            if city and city.strip().lower() not in item["city"].lower():
                continue
            if category and category.strip() != item["category"]:
                continue
            demo_reports.append(item)

    all_items = real_reports + demo_reports
    category_counts = {}
    for item in all_items:
        cat = item["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1

    return {
        "incidents": all_items,
        "real_count": len(real_reports),
        "demo_count": len(demo_reports),
        "category_counts": category_counts,
        "safety_alerts": [
            "High awareness advisory: Never scan UPI QR codes to receive money.",
            "Law enforcement agencies in India never conduct 'Digital Arrests' via video calls.",
        ],
    }


@router.get("/geo/ip-intelligence", dependencies=[Depends(geo_limiter)])
def get_ip_intelligence(
    ip: str = Query(..., min_length=7, max_length=45),
    current_user: dict = Depends(get_current_user),
):
    try:
        return lookup_ip_intelligence(ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
