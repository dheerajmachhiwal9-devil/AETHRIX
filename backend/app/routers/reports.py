"""PDF Investigation Report Generator endpoints."""

import uuid
from datetime import datetime, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.database import get_db
from app.models.schemas import ReportGenerateRequest
from app.security import get_current_user
from app.services.report_generator import generate_investigation_pdf

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_report(payload: ReportGenerateRequest, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    uid = current_user["id"]
    subject = "General Threat Investigation"
    risk_score = "N/A"
    risk_level = "Uncertain"
    evidence = []
    ai_summary = None
    limitations = []
    recommended_actions = []

    if payload.scan_id:
        if not ObjectId.is_valid(payload.scan_id):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid scan_id.")
        scan = db["scan_history"].find_one({"_id": ObjectId(payload.scan_id), "user_id": uid})
        if not scan:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        subject = scan.get("normalized_url", subject)
        risk_score = scan.get("risk_score", "N/A")
        risk_level = scan.get("risk_level", "Uncertain")
        evidence = scan.get("indicators", [])
        limitations = scan.get("limitations", [])
        recommended_actions = scan.get("recommended_safety_steps", [])

    if payload.investigation_id:
        if not ObjectId.is_valid(payload.investigation_id):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid investigation_id.")
        inv = db["investigations"].find_one({"_id": ObjectId(payload.investigation_id), "user_id": uid})
        if not inv:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
        subject = inv.get("subject", subject)
        ai_summary = inv.get("investigation")
        if ai_summary and risk_level == "Uncertain":
            risk_level = ai_summary.get("severity", "Uncertain")
        if ai_summary:
            recommended_actions = recommended_actions or ai_summary.get("safety_action_plan", [])
            limitations = limitations or ai_summary.get("limitations", [])

    if not payload.scan_id and not payload.investigation_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either scan_id or investigation_id to generate a report from real results.",
        )

    report_id = f"AET-{uuid.uuid4().hex[:10].upper()}"
    now_iso = datetime.now(timezone.utc).isoformat()

    report_doc = {
        "report_id": report_id,
        "user_id": uid,
        "title": payload.title or "AETHRIX Threat Investigation Report",
        "scan_id": payload.scan_id,
        "investigation_id": payload.investigation_id,
        "subject": subject,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "evidence": evidence,
        "ai_summary": ai_summary,
        "limitations": limitations,
        "recommended_actions": recommended_actions,
        "created_at": now_iso,
    }
    db["reports"].insert_one(report_doc)
    report_doc.pop("_id", None)
    return report_doc


@router.get("")
def list_reports(current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    cursor = db["reports"].find({"user_id": current_user["id"]}).sort("created_at", -1).limit(30)
    items = []
    for doc in cursor:
        doc.pop("_id", None)
        items.append(doc)
    return {"reports": items}


@router.get("/{report_id}")
def get_report(
    report_id: str,
    format: str = Query(default="pdf", pattern="^(pdf|json)$"),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    doc = db["reports"].find_one({"report_id": report_id, "user_id": current_user["id"]})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    doc.pop("_id", None)

    if format == "json":
        return doc

    pdf_bytes = generate_investigation_pdf(doc)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_id}.pdf"'},
    )


@router.delete("/{report_id}")
def delete_report(report_id: str, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    res = db["reports"].delete_one({"report_id": report_id, "user_id": current_user["id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return {"status": "deleted", "report_id": report_id}
