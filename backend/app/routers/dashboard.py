"""Dashboard metrics and recent activity computed strictly from stored user records."""

from fastapi import APIRouter, Depends

from app.database import get_db
from app.security import get_current_user
from app.services.campaign_service import build_threat_campaigns

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    uid = current_user["id"]

    total_scans = db["scan_history"].count_documents({"user_id": uid})
    high_risk = db["scan_history"].count_documents({"user_id": uid, "risk_level": "High"})
    medium_risk = db["scan_history"].count_documents({"user_id": uid, "risk_level": "Medium"})
    low_risk = db["scan_history"].count_documents({"user_id": uid, "risk_level": "Low"})

    fraud_high = db["fraud_reports"].count_documents({"user_id": uid, "risk_level": "High"})
    fraud_medium = db["fraud_reports"].count_documents({"user_id": uid, "risk_level": "Medium"})
    fraud_low = db["fraud_reports"].count_documents({"user_id": uid, "risk_level": "Low"})

    total_investigations = db["investigations"].count_documents({"user_id": uid})
    total_incidents = db["incident_reports"].count_documents({"user_id": uid})
    campaigns = build_threat_campaigns(db, uid)

    return {
        "total_scans": total_scans,
        "high_risk_detections": high_risk + fraud_high,
        "medium_risk_detections": medium_risk + fraud_medium,
        "low_risk_detections": low_risk + fraud_low,
        "url_risk_distribution": {
            "High": high_risk,
            "Medium": medium_risk,
            "Low": low_risk,
        },
        "total_investigations": total_investigations,
        "total_fraud_analyses": fraud_high + fraud_medium + fraud_low,
        "total_incidents_reported": total_incidents,
        "active_campaign_clusters": len(campaigns),
    }


@router.get("/recent")
def get_dashboard_recent(current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    uid = current_user["id"]

    scans = []
    for doc in db["scan_history"].find({"user_id": uid}).sort("created_at", -1).limit(5):
        scans.append(
            {
                "id": str(doc["_id"]),
                "normalized_url": doc.get("normalized_url"),
                "risk_score": doc.get("risk_score"),
                "risk_level": doc.get("risk_level"),
                "created_at": doc.get("created_at"),
            }
        )

    investigations = []
    for doc in db["investigations"].find({"user_id": uid}).sort("created_at", -1).limit(5):
        investigations.append(
            {
                "id": str(doc["_id"]),
                "indicator_type": doc.get("indicator_type"),
                "subject": doc.get("subject", "")[:100],
                "ai_available": doc.get("ai_available", False),
                "severity": (doc.get("investigation") or {}).get("severity", "Uncertain"),
                "created_at": doc.get("created_at"),
            }
        )

    incidents = []
    for doc in db["incident_reports"].find({"user_id": uid}).sort("created_at", -1).limit(5):
        incidents.append(
            {
                "id": str(doc["_id"]),
                "title": doc.get("title"),
                "category": doc.get("category"),
                "city": doc.get("city"),
                "created_at": doc.get("created_at"),
            }
        )

    return {
        "recent_scans": scans,
        "recent_investigations": investigations,
        "recent_incidents": incidents,
    }
