"""URL feature extraction, SSRF-safe validation, and explainable risk scoring."""

import ipaddress
import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import httpx

from app.config import get_settings
from app.services.ml_model import predict_url_risk

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "bank",
    "kyc",
    "otp",
    "password",
    "confirm",
    "wallet",
    "refund",
    "reward",
    "claim",
    "unlock",
    "suspended",
    "upi",
    "pan",
    "aadhaar",
    "cbi",
    "arrest",
    "bonus",
    "airdrop",
    "crypto",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".club",
    ".info",
    ".work",
    ".zip",
    ".mov",
}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}


def _is_ip_blocked(ip_obj: ipaddress._BaseAddress) -> bool:
    """Block private, loopback, link-local, multicast, reserved, and unspecified IPs."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_and_normalize_url(raw_url: str) -> Tuple[str, str, List[str]]:
    """Validate URL syntax and enforce strict SSRF protections.

    Returns (normalized_url, hostname, ssrf_notes).
    Raises ValueError on invalid or blocked URLs.
    """
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")

    # Reject dangerous non-HTTP schemes explicitly
    lowered = candidate.lower()
    for bad_scheme in ("javascript:", "data:", "vbscript:", "file:", "ftp:", "gopher:"):
        if lowered.startswith(bad_scheme):
            raise ValueError(f"Unsupported or unsafe URL scheme: {bad_scheme}")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname or "." not in hostname and not _is_valid_ip_literal(hostname):
        # Allow single-label only if it's an IP literal (which SSRF check will then inspect)
        if not hostname:
            raise ValueError("URL must contain a valid hostname.")
        raise ValueError("URL hostname must be a valid domain name.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith((".local", ".internal", ".localhost")):
        raise ValueError("Access to internal or metadata hostnames is blocked by SSRF policy.")

    ssrf_notes: List[str] = []

    # Check literal IP
    if _is_valid_ip_literal(hostname):
        if hostname in CLOUD_METADATA_IPS:
            raise ValueError("Cloud metadata endpoint IP is blocked by SSRF policy.")
        ip_obj = ipaddress.ip_address(hostname)
        if _is_ip_blocked(ip_obj):
            raise ValueError("Private, loopback, link-local, or reserved IP addresses are blocked by SSRF policy.")
        ssrf_notes.append("Direct IP literal passed public-range SSRF check.")
    else:
        # DNS resolution check + rebinding guard (never connects to target)
        try:
            addr_info = socket.getaddrinfo(hostname, None)
            resolved_ips = set()
            for item in addr_info:
                ip_str = str(item[4][0]).split("%")[0]
                resolved_ips.add(ip_str)
                if ip_str in CLOUD_METADATA_IPS:
                    raise ValueError("Resolved IP points to a cloud metadata endpoint (blocked by SSRF policy).")
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_ip_blocked(ip_obj):
                    raise ValueError(
                        "Resolved IP belongs to a private, loopback, or reserved range (blocked by SSRF policy)."
                    )
            if len(resolved_ips) > 1:
                ssrf_notes.append("Multiple DNS A/AAAA records observed; passive analysis used to avoid DNS rebinding.")
        except (socket.gaierror, OSError, UnicodeError):
            ssrf_notes.append("Hostname could not be resolved via DNS; static analysis performed without network fetch.")

    normalized = parsed.geturl()
    return normalized, hostname, ssrf_notes


def validate_redirect_url(redirect_url: str) -> str:
    """Revalidate any redirect destination against SSRF rules before allowing it."""
    normalized, _, _ = validate_and_normalize_url(redirect_url)
    return normalized


def _is_valid_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_url_features(normalized_url: str, hostname: str) -> Dict[str, Any]:
    """Extract numeric and structural features from a normalized URL."""
    parsed = urlparse(normalized_url)
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}" if parsed.query else (parsed.path or "")
    lowered_full = normalized_url.lower()

    has_ip = _is_valid_ip_literal(hostname)
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered_full]
    special_chars = sum(normalized_url.count(ch) for ch in ("@", "-", "_", "?", "=", "&", "%", "!"))

    # Subdomain count: e.g. login.bank.example.com -> 2 subdomains
    if has_ip:
        subdomain_count = 0
    else:
        parts = [p for p in hostname.split(".") if p]
        subdomain_count = max(0, len(parts) - 2)

    is_shortener = hostname in URL_SHORTENERS or any(hostname.endswith(f".{s}") for s in URL_SHORTENERS)
    has_punycode = "xn--" in hostname
    excessive_hyphens = hostname.count("-") >= 3
    suspicious_tld = any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)
    has_at_symbol = "@" in normalized_url
    has_double_slash_redirect = "//" in (parsed.path or "")
    digits_in_domain = sum(c.isdigit() for c in hostname)

    suspicious_patterns: List[str] = []
    if has_punycode:
        suspicious_patterns.append("Punycode/IDN domain (possible homograph lookalike)")
    if excessive_hyphens:
        suspicious_patterns.append("Excessive hyphens in domain")
    if suspicious_tld:
        suspicious_patterns.append("High-abuse TLD detected")
    if has_at_symbol:
        suspicious_patterns.append("Contains '@' symbol in URL (credential/host obfuscation)")
    if has_double_slash_redirect:
        suspicious_patterns.append("Double-slash path redirect pattern")
    if not has_ip and digits_in_domain >= 4:
        suspicious_patterns.append("Unusually high digit count in domain")

    return {
        "url_length": len(normalized_url),
        "uses_https": parsed.scheme.lower() == "https",
        "domain_length": len(hostname),
        "has_ip_in_hostname": has_ip,
        "suspicious_keywords_count": len(matched_keywords),
        "matched_keywords": matched_keywords,
        "special_characters_count": special_chars,
        "subdomain_count": subdomain_count,
        "is_url_shortener": is_shortener,
        "suspicious_domain_patterns": suspicious_patterns,
        "suspicious_pattern_count": len(suspicious_patterns),
        "path_length": len(path_and_query),
    }


def feature_vector_from_dict(features: Dict[str, Any]) -> List[float]:
    """Convert extracted URL feature dict into ordered numeric vector for ML."""
    return [
        float(features["url_length"]),
        1.0 if features["uses_https"] else 0.0,
        float(features["domain_length"]),
        1.0 if features["has_ip_in_hostname"] else 0.0,
        float(features["suspicious_keywords_count"]),
        float(features["special_characters_count"]),
        float(features["subdomain_count"]),
        1.0 if features["is_url_shortener"] else 0.0,
        float(features["suspicious_pattern_count"]),
    ]


def _query_virustotal_if_configured(normalized_url: str) -> Dict[str, Any]:
    """Optionally query VirusTotal v3 if VIRUSTOTAL_API_KEY is configured."""
    settings = get_settings()
    api_key = (settings.VIRUSTOTAL_API_KEY or "").strip()
    if not api_key:
        return {
            "checked": False,
            "provider": "VirusTotal",
            "status": "not_configured",
            "detail": "No external threat feed API key configured; heuristic and ML layers used.",
        }

    try:
        import base64

        url_id = base64.urlsafe_b64encode(normalized_url.encode("utf-8")).decode("utf-8").strip("=")
        with httpx.Client(timeout=6.0) as client:
            resp = client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": api_key},
            )
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            return {
                "checked": True,
                "provider": "VirusTotal",
                "status": "matched",
                "malicious_votes": malicious,
                "suspicious_votes": suspicious,
                "detail": f"VirusTotal reported {malicious} malicious and {suspicious} suspicious detections.",
            }
        return {
            "checked": True,
            "provider": "VirusTotal",
            "status": f"http_{resp.status_code}",
            "detail": "URL not found in VirusTotal cache or feed returned non-200 status.",
        }
    except Exception as exc:
        return {
            "checked": False,
            "provider": "VirusTotal",
            "status": "error",
            "detail": f"Threat feed lookup failed safely: {type(exc).__name__}",
        }


def analyze_url(raw_url: str, use_threat_feed: bool = True) -> Dict[str, Any]:
    """Run full explainable URL threat analysis without fetching the target URL."""
    normalized_url, hostname, ssrf_notes = validate_and_normalize_url(raw_url)
    features = extract_url_features(normalized_url, hostname)

    indicators: List[Dict[str, str]] = []
    heuristic_score = 0

    if not features["uses_https"]:
        heuristic_score += 18
        indicators.append(
            {
                "name": "Insecure HTTP Transport",
                "severity": "medium",
                "explanation": "URL uses unencrypted HTTP instead of HTTPS, exposing traffic to interception.",
                "source": "heuristic",
            }
        )

    if features["has_ip_in_hostname"]:
        heuristic_score += 30
        indicators.append(
            {
                "name": "Raw IP Address Hostname",
                "severity": "high",
                "explanation": "Legitimate services rarely ask users to log in via raw IP addresses.",
                "source": "heuristic",
            }
        )

    if features["suspicious_keywords_count"] > 0:
        pts = min(28, features["suspicious_keywords_count"] * 9)
        heuristic_score += pts
        indicators.append(
            {
                "name": "Suspicious Credential/Lure Keywords",
                "severity": "high" if features["suspicious_keywords_count"] >= 2 else "medium",
                "explanation": f"Detected keywords commonly used in phishing lures: {', '.join(features['matched_keywords'][:6])}.",
                "source": "heuristic",
            }
        )

    if features["is_url_shortener"]:
        heuristic_score += 16
        indicators.append(
            {
                "name": "URL Shortener Detected",
                "severity": "medium",
                "explanation": "Shortened URLs obscure the final destination domain and are frequently abused in SMS/WhatsApp scams.",
                "source": "heuristic",
            }
        )

    if features["subdomain_count"] >= 3:
        heuristic_score += 15
        indicators.append(
            {
                "name": "Excessive Subdomains",
                "severity": "medium",
                "explanation": f"Hostname contains {features['subdomain_count']} subdomains, a common technique to mimic trusted brands.",
                "source": "heuristic",
            }
        )

    if features["url_length"] > 90:
        heuristic_score += 10
        indicators.append(
            {
                "name": "Long URL Structure",
                "severity": "low",
                "explanation": f"URL length is {features['url_length']} characters, which can hide the true domain on mobile screens.",
                "source": "heuristic",
            }
        )

    if features["special_characters_count"] >= 6:
        heuristic_score += 10
        indicators.append(
            {
                "name": "High Special Character Density",
                "severity": "low",
                "explanation": f"Found {features['special_characters_count']} special characters in URL parameters/path.",
                "source": "heuristic",
            }
        )

    for pattern in features["suspicious_domain_patterns"]:
        heuristic_score += 15
        indicators.append(
            {
                "name": "Suspicious Domain Pattern",
                "severity": "high" if "Punycode" in pattern or "@" in pattern else "medium",
                "explanation": pattern,
                "source": "heuristic",
            }
        )

    heuristic_score = min(100, heuristic_score)

    # ML layer
    vector = feature_vector_from_dict(features)
    ml_result = predict_url_risk(vector)
    if ml_result["available"]:
        ml_prob = ml_result["phishing_probability"]
        if ml_result["prediction"] == "phishing":
            indicators.append(
                {
                    "name": "ML Phishing Classifier Alert",
                    "severity": "high" if ml_prob >= 0.75 else "medium",
                    "explanation": f"Trained scikit-learn model classified URL features as phishing ({round(ml_prob * 100, 1)}% confidence).",
                    "source": "ml_model",
                }
            )
        combined_score = int(round(0.65 * heuristic_score + 0.35 * (ml_prob * 100)))
    else:
        combined_score = heuristic_score

    # Optional threat feed layer
    threat_feed = (
        _query_virustotal_if_configured(normalized_url)
        if use_threat_feed
        else {"checked": False, "provider": "VirusTotal", "status": "skipped_by_user", "detail": "Skipped by user."}
    )
    if threat_feed.get("malicious_votes", 0) > 0:
        combined_score = max(combined_score, 85)
        indicators.append(
            {
                "name": "External Threat Feed Detection",
                "severity": "high",
                "explanation": threat_feed["detail"],
                "source": "threat_feed",
            }
        )

    risk_score = max(0, min(100, combined_score))
    if risk_score >= 65:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    recommendations = [
        "Do NOT enter passwords, OTPs, UPI PINs, or card details on unfamiliar links.",
        "Verify the official domain independently via a trusted bookmark or official app.",
        "If you already shared credentials or money in India, call 1930 or report at cybercrime.gov.in immediately.",
    ]
    if risk_level == "Low":
        recommendations.insert(
            0,
            "Note: Low indicator count does NOT guarantee a site is safe. Always verify sender identity.",
        )

    return {
        "normalized_url": normalized_url,
        "hostname": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "features": features,
        "indicators": indicators,
        "ml_prediction": ml_result,
        "threat_feed": threat_feed,
        "ssrf_notes": ssrf_notes,
        "data_sources": {
            "heuristic_engine": True,
            "ml_model": ml_result["available"],
            "threat_feed_checked": threat_feed.get("checked", False),
        },
        "limitations": [
            "URL was NOT fetched or opened by AETHRIX to prevent SSRF and malware exposure.",
            "Absence of suspicious URL indicators never proves a website is safe.",
        ],
        "recommended_safety_steps": recommendations,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
