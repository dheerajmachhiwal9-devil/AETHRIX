"""APK Analyzer, Identity Shield, and Document Misuse Intelligence with magic-byte upload validation."""

import os
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status

from app.config import get_settings
from app.database import get_db, log_security_event, sanitize_nosql_input
from app.security import RateLimiter, get_current_user
from app.services.apk_analyzer import analyze_apk_bytes
from app.services.document_analyzer import analyze_document_bytes
from app.services.identity_analyzer import assess_identity_report

router = APIRouter(prefix="/api", tags=["Threat Modules"])
upload_limiter = RateLimiter(max_requests=15, window_seconds=60)


def _safe_extension_and_validate_path(raw_filename: str, allowed_exts: tuple[str, ...]) -> tuple[str, str]:
    """Reject path traversal and assign a random server-side filename."""
    if not raw_filename or ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid filename (path traversal rejected).")
    base = os.path.basename(raw_filename)
    _, ext = os.path.splitext(base.lower())
    if ext not in allowed_exts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension. Allowed: {', '.join(allowed_exts)}",
        )
    random_name = f"{uuid.uuid4().hex}{ext}"
    return ext, random_name


def _validate_magic_bytes(ext: str, content: bytes) -> None:
    """Verify actual file content magic bytes match the declared extension."""
    if ext == ".apk" and not content.startswith(b"PK"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File content is not a valid APK/ZIP archive.")
    if ext == ".png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File content does not match PNG signature.")
    if ext in (".jpg", ".jpeg") and not content.startswith(b"\xff\xd8\xff"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File content does not match JPEG signature.")
    if ext == ".webp" and not (content[:4] == b"RIFF" and content[8:12] == b"WEBP"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File content does not match WEBP signature.")
    if ext == ".pdf" and not content.startswith(b"%PDF-"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File content does not match PDF signature.")


def _read_limited_upload(upload: UploadFile, max_mb: int) -> bytes:
    max_bytes = max_mb * 1024 * 1024
    data = upload.file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_mb} MB.",
        )
    if len(data) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    return data


@router.post("/apk/analyze", dependencies=[Depends(upload_limiter)])
def analyze_apk(
    request: Request,
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    ext, safe_name = _safe_extension_and_validate_path(file.filename or "", (".apk",))
    settings = get_settings()
    content = _read_limited_upload(file, settings.MAX_UPLOAD_MB)
    _validate_magic_bytes(ext, content)

    try:
        result = analyze_apk_bytes(safe_name, content)
    except ValueError as exc:
        log_security_event(db, "apk_upload_rejected", current_user["id"], str(exc), request.client.host if request.client else None, "warning")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    db["threat_indicators"].insert_one(
        {
            "user_id": current_user["id"],
            "indicator_type": "apk_sha256",
            "value": result["sha256"],
            "filename": safe_name,
            "risk_level": result["risk_level"],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    return result


@router.post("/identity/report", dependencies=[Depends(upload_limiter)])
def report_identity_impersonation(
    profile_url: str = Form(..., min_length=5, max_length=1000),
    platform: str = Form(..., min_length=2, max_length=80),
    description: str = Form(..., min_length=10, max_length=3000),
    claimed_person_name: Optional[str] = Form(default=None, max_length=120),
    evidence_image: Optional[UploadFile] = File(default=None),
    current_user: dict = Depends(get_current_user),
    db=Depends(get_db),
):
    sanitize_nosql_input({"profile_url": profile_url, "platform": platform, "description": description})
    evidence_bytes = None
    evidence_filename = None
    if evidence_image is not None and evidence_image.filename:
        ext, safe_name = _safe_extension_and_validate_path(evidence_image.filename, (".png", ".jpg", ".jpeg", ".webp"))
        evidence_bytes = _read_limited_upload(evidence_image, 5)
        _validate_magic_bytes(ext, evidence_bytes)
        evidence_filename = safe_name

    result = assess_identity_report(
        profile_url=profile_url,
        platform=platform,
        description=description,
        claimed_person_name=claimed_person_name,
        evidence_bytes=evidence_bytes,
        evidence_filename=evidence_filename,
    )
    db["threat_indicators"].insert_one(
        {
            "user_id": current_user["id"],
            "indicator_type": "identity_profile",
            "value": result["profile_url"],
            "platform": platform,
            "risk_level": result["risk_level"],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    return result


@router.post("/document/analyze", dependencies=[Depends(upload_limiter)])
def analyze_document(
    document_type: str = Form(..., min_length=2, max_length=80),
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
):
    ext, safe_name = _safe_extension_and_validate_path(file.filename or "", (".png", ".jpg", ".jpeg", ".webp", ".pdf"))
    settings = get_settings()
    content = _read_limited_upload(file, min(settings.MAX_UPLOAD_MB, 10))
    _validate_magic_bytes(ext, content)
    return analyze_document_bytes(filename=safe_name, content=content, document_type=document_type)
