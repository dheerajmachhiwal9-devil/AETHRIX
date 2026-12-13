"""Campaign Detection endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status

from app.database import get_db
from app.security import get_current_user
from app.services.campaign_service import build_threat_campaigns

router = APIRouter(prefix="/api/campaigns", tags=["Campaign Detection"])


@router.get("")
def list_campaigns(current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    campaigns = build_threat_campaigns(db, current_user["id"])
    return {"campaigns": campaigns, "total": len(campaigns)}


@router.get("/{campaign_id}")
def get_campaign_detail(campaign_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    campaigns = build_threat_campaigns(db, current_user["id"])
    for camp in campaigns:
        if camp["campaign_id"] == campaign_id:
            return camp
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Campaign cluster not found.")
