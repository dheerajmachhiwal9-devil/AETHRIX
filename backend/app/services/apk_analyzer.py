"""Static Android APK analyzer (never installs or executes uploaded APKs)."""

import hashlib
import os
import re
import tempfile
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List

SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS": ("high", "Can read incoming SMS messages including banking OTPs."),
    "android.permission.RECEIVE_SMS": ("high", "Can intercept incoming SMS messages in the background."),
    "android.permission.SEND_SMS": ("high", "Can send SMS messages without user awareness (toll fraud/spreading links)."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("high", "Accessibility abuse allows reading screen content and simulating taps."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("medium", "Can draw overlays on top of banking or UPI apps."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "Can silently prompt installation of secondary APKs."),
    "android.permission.READ_CONTACTS": ("medium", "Can harvest user contact lists for extortion or spam."),
    "android.permission.CAMERA": ("low", "Can access device camera."),
    "android.permission.RECORD_AUDIO": ("medium", "Can record microphone audio."),
    "android.permission.READ_CALL_LOG": ("medium", "Can access call history."),
    "android.permission.INTERNET": ("low", "Allows network communication."),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("low", "Allows starting automatically on device boot."),
}


def analyze_apk_bytes(filename: str, content: bytes) -> Dict[str, Any]:
    """Perform safe static analysis on uploaded APK bytes using a temporary file."""
    sha256_hash = hashlib.sha256(content).hexdigest()
    file_size = len(content)

    if not content.startswith(b"PK"):
        raise ValueError("Uploaded file is not a valid ZIP/APK archive (missing PK header).")

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp:
            tmp.write(content)
            temp_path = tmp.name

        if not zipfile.is_zipfile(temp_path):
            raise ValueError("Uploaded file failed ZIP/APK structural validation.")

        with zipfile.ZipFile(temp_path, "r") as zf:
            names = zf.namelist()
            has_manifest = "AndroidManifest.xml" in names
            dex_files = [n for n in names if n.endswith(".dex")]
            has_cert = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)

            detected_permissions: List[Dict[str, str]] = []
            package_hint = None

            if has_manifest:
                manifest_bytes = zf.read("AndroidManifest.xml")
                # Extract both ASCII and UTF-16LE strings from binary AXML
                ascii_text = manifest_bytes.decode("latin-1", errors="ignore")
                utf16_text = manifest_bytes.decode("utf-16-le", errors="ignore")
                combined_text = ascii_text + "\n" + utf16_text

                for perm, (sev, desc) in SENSITIVE_PERMISSIONS.items():
                    if perm in combined_text:
                        detected_permissions.append(
                            {
                                "permission": perm,
                                "severity": sev,
                                "explanation": desc,
                            }
                        )

                pkg_match = re.search(r"([a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z0-9_.]+)", combined_text)
                if pkg_match:
                    candidate = pkg_match.group(1)
                    if not candidate.startswith("android.permission"):
                        package_hint = candidate[:80]

        perm_names = {p["permission"] for p in detected_permissions}
        combo_alerts: List[Dict[str, str]] = []

        if {"android.permission.READ_SMS", "android.permission.INTERNET"}.issubset(perm_names):
            combo_alerts.append(
                {
                    "title": "SMS Interception + Network Exfiltration Combination",
                    "severity": "high",
                    "explanation": "App requests both SMS read access and Internet access, a common pattern in OTP-stealing APKs.",
                }
            )
        if {"android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"}.issubset(perm_names):
            combo_alerts.append(
                {
                    "title": "Accessibility + Screen Overlay Combination",
                    "severity": "high",
                    "explanation": "Combining accessibility control with screen overlays is frequently used in banking overlay trojans.",
                }
            )
        if "android.permission.REQUEST_INSTALL_PACKAGES" in perm_names:
            combo_alerts.append(
                {
                    "title": "Dropper / Side-Loading Capability",
                    "severity": "medium",
                    "explanation": "App can request installation of additional unverified APKs.",
                }
            )

        high_count = sum(1 for p in detected_permissions if p["severity"] == "high")
        risk_score = min(100, high_count * 18 + len(combo_alerts) * 20 + (10 if not has_cert else 0))
        risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 25 else "Low")

        return {
            "filename": os.path.basename(filename),
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "package_metadata": {
                "package_name_hint": package_hint or "Unavailable (binary AXML requires Android SDK aapt/androguard)",
                "has_android_manifest": has_manifest,
                "dex_count": len(dex_files),
                "has_signing_certificate": has_cert,
                "total_archive_entries": len(names),
            },
            "permissions": detected_permissions,
            "suspicious_combinations": combo_alerts,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "limitations": [
                "Static metadata and string inspection only; uploaded APKs are NEVER installed or executed.",
                "Static analysis does NOT prove an APK is malware or safe.",
                "Android SDK aapt/androguard is not required; binary AXML string extraction may miss obfuscated attributes.",
            ],
            "recommended_safety_steps": [
                "Never install APK files received over WhatsApp, Telegram, or SMS (common in 'challan', 'KYC', or 'wedding card' scams).",
                "Install apps only from official app stores and verify the developer name.",
                "Check Play Protect and revoke Accessibility/Install-unknown-apps permissions if suspicious.",
            ],
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
