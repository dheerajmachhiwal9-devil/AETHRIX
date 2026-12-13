"""Identity Shield: Fake profile & impersonation assessment (no private social DB access)."""

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def assess_identity_report(
    profile_url: str,
    platform: str,
    description: str,
    claimed_person_name: Optional[str] = None,
    evidence_bytes: Optional[bytes] = None,
    evidence_filename: Optional[str] = None,
) -> Dict[str, Any]:
    """Assess reported social profile impersonation indicators based strictly on submitted evidence."""
    parsed = urlparse(profile_url.strip() if "://" in profile_url else f"https://{profile_url.strip()}")
    hostname = (parsed.hostname or "").lower()
    lowered_desc = description.lower()

    indicators: List[Dict[str, str]] = []
    score = 15

    # Check suspicious handle patterns in URL
    path_lower = (parsed.path or "").lower()
    if any(token in path_lower for token in ("official", "real", "backup", "vip", "support", "helpdesk", "_0", "111")):
        score += 20
        indicators.append(
            {
                "title": "Impersonation Handle Pattern",
                "severity": "medium",
                "explanation": "Profile URL path contains handle modifiers commonly used by clone accounts (e.g., 'official', 'backup', 'support').",
            }
        )

    if any(kw in lowered_desc for kw in ("asking for money", "loan", "upi", "gift card", "emergency", "crypto", "investment")):
        score += 35
        indicators.append(
            {
                "title": "Financial Solicitation Reported",
                "severity": "high",
                "explanation": "Description indicates the account is soliciting money or financial transfers under someone else's identity.",
            }
        )

    if any(kw in lowered_desc for kw in ("photo", "dp", "profile picture", "stolen", "fake account", "impersonat")):
        score += 20
        indicators.append(
            {
                "title": "Unauthorized Name/Photo Use Reported",
                "severity": "medium",
                "explanation": "User reported unauthorized reuse of personal name or profile imagery.",
            }
        )

    evidence_meta = None
    if evidence_bytes:
        evidence_meta = {
            "filename": evidence_filename or "evidence_upload",
            "size_bytes": len(evidence_bytes),
            "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        }

    risk_score = min(100, score)
    risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 30 else "Low")

    return {
        "profile_url": parsed.geturl(),
        "hostname": hostname,
        "platform": platform,
        "claimed_person_name": claimed_person_name,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "evidence_metadata": evidence_meta,
        "limitations": [
            "AETHRIX does NOT have access to private social media platform databases or account ownership records.",
            "Image similarity or profile metadata alone does NOT prove impersonation.",
        ],
        "recommended_safety_steps": [
            f"Report the impersonating profile directly inside {platform}'s official Report/Impersonation flow.",
            "Alert your contacts/followers not to respond to money or OTP requests from the fake handle.",
            "Preserve screenshots and URLs and file a report at https://cybercrime.gov.in/ if financial fraud or harassment occurred.",
        ],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
