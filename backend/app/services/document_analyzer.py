"""Document Misuse Intelligence: metadata/tampering indicators & sensitive data masking."""

import io
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from PIL import ExifTags, Image

EDITING_SOFTWARE_MARKERS = ("photoshop", "gimp", "canva", "pixlr", "illustrator", "coreldraw", "snapseed", "lightroom")


def mask_sensitive_numbers(text: str) -> str:
    """Redact Aadhaar-like 12-digit numbers and PAN-like 10-char identifiers."""
    # Mask 12-digit Aadhaar patterns (with or without spaces)
    masked = re.sub(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "XXXX-XXXX-XXXX", text)
    # Mask PAN pattern (5 letters, 4 digits, 1 letter)
    masked = re.sub(r"\b[A-Z]{5}\d{4}[A-Z]\b", "XXXXX0000X", masked)
    return masked


def analyze_document_bytes(filename: str, content: bytes, document_type: str) -> Dict[str, Any]:
    """Inspect uploaded document image for editing/layout indicators without retaining it."""
    indicators: List[Dict[str, str]] = []
    score = 10
    image_info: Dict[str, Any] = {"filename": filename, "size_bytes": len(content), "document_type": document_type}
    extracted_text_masked = ""
    ocr_status = "not_configured"

    try:
        with Image.open(io.BytesIO(content)) as img:
            image_info["format"] = img.format
            image_info["dimensions"] = f"{img.width}x{img.height}"
            image_info["mode"] = img.mode

            if img.width < 400 or img.height < 250:
                score += 15
                indicators.append(
                    {
                        "title": "Low Resolution Document Image",
                        "severity": "low",
                        "explanation": "Low resolution can obscure security holograms, micro-text, or digital tampering artifacts.",
                    }
                )

            exif_data = {}
            raw_exif = img.getexif()
            if raw_exif:
                for tag_id, val in raw_exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    exif_data[str(tag_name)] = str(val)[:120]

            software_str = (exif_data.get("Software", "") + " " + str(img.info.get("Software", ""))).lower()
            if any(marker in software_str for marker in EDITING_SOFTWARE_MARKERS):
                score += 45
                indicators.append(
                    {
                        "title": "Image-Editing Software Metadata Detected",
                        "severity": "high",
                        "explanation": f"EXIF/metadata references image-editing software ({software_str.strip()}), which may indicate alteration.",
                    }
                )
            image_info["exif_summary"] = {k: exif_data[k] for k in list(exif_data.keys())[:8]}

            # Optional OCR if pytesseract + tesseract binary are available
            try:
                import pytesseract  # type: ignore

                raw_text = pytesseract.image_to_string(img)
                extracted_text_masked = mask_sensitive_numbers(raw_text.strip())[:1000]
                ocr_status = "completed_masked"
            except Exception:
                ocr_status = "unavailable (Tesseract OCR not installed on host)"
    except Exception:
        # Handle non-image (e.g., PDF) gracefully
        image_info["format"] = "non_image_or_pdf"
        ocr_status = "skipped_for_non_image"
        if b"/Producer" in content and any(m.encode() in content.lower() for m in EDITING_SOFTWARE_MARKERS):
            score += 35
            indicators.append(
                {
                    "title": "PDF Producer Editing Marker",
                    "severity": "medium",
                    "explanation": "PDF metadata references graphic editing software.",
                }
            )

    risk_score = min(100, score)
    risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 30 else "Low")

    return {
        "document_info": image_info,
        "ocr_status": ocr_status,
        "extracted_text_masked": extracted_text_masked,
        "alteration_indicators": indicators,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "misuse_scenarios": [
            "Identity theft for fraudulent SIM cards, mule bank accounts, or instant loan apps.",
            "Forged KYC verification using edited PAN/Aadhaar copies.",
        ],
        "limitations": [
            "AETHRIX does NOT perform official government document verification and does NOT connect to UIDAI/NSDL/government databases.",
            "Uploaded documents are processed in memory and are NOT retained on disk.",
        ],
        "recommended_safety_steps": [
            "Use masked Aadhaar (VID/Masked Aadhaar) whenever sharing ID copies.",
            "Add a watermark stating the purpose and date when sharing KYC documents.",
            "Enable Aadhaar biometric lock via the official mAadhaar app/UIDAI portal.",
        ],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
