"""GEO SHIELD: Consent-based incident mapping & approximate IP geolocation."""

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings

# Clearly labelled demonstration incidents (distinct from real user reports)
DEMO_SAMPLE_INCIDENTS: List[Dict[str, Any]] = [
    {
        "id": "demo-1",
        "title": "[DEMO SAMPLE] KYC Update Phishing SMS Cluster",
        "category": "phishing",
        "city": "Mumbai",
        "state_region": "Maharashtra",
        "latitude": 19.08,
        "longitude": 72.88,
        "data_origin": "demonstration_sample",
        "description": "Demonstration sample illustrating fake bank KYC SMS phishing reports.",
        "created_at": "2026-01-15T10:00:00+00:00",
    },
    {
        "id": "demo-2",
        "title": "[DEMO SAMPLE] QR-Code Refund Scam Pattern",
        "category": "upi_fraud",
        "city": "Bengaluru",
        "state_region": "Karnataka",
        "latitude": 12.97,
        "longitude": 77.59,
        "data_origin": "demonstration_sample",
        "description": "Demonstration sample illustrating marketplace QR-code payment traps.",
        "created_at": "2026-01-18T14:30:00+00:00",
    },
    {
        "id": "demo-3",
        "title": "[DEMO SAMPLE] Fake Courier Digital Arrest Call",
        "category": "digital_arrest",
        "city": "New Delhi",
        "state_region": "Delhi",
        "latitude": 28.61,
        "longitude": 77.21,
        "data_origin": "demonstration_sample",
        "description": "Demonstration sample illustrating impersonation of law enforcement over video call.",
        "created_at": "2026-01-20T09:15:00+00:00",
    },
    {
        "id": "demo-4",
        "title": "[DEMO SAMPLE] Malicious Challan APK Forwarding",
        "category": "malicious_apk",
        "city": "Hyderabad",
        "state_region": "Telangana",
        "latitude": 17.39,
        "longitude": 78.49,
        "data_origin": "demonstration_sample",
        "description": "Demonstration sample illustrating fake traffic challan APK distribution.",
        "created_at": "2026-01-22T16:45:00+00:00",
    },
]

CITY_COORDS = {
    "mumbai": (19.08, 72.88),
    "delhi": (28.61, 77.21),
    "new delhi": (28.61, 77.21),
    "bengaluru": (12.97, 77.59),
    "bangalore": (12.97, 77.59),
    "hyderabad": (17.39, 78.49),
    "chennai": (13.08, 80.27),
    "kolkata": (22.57, 88.36),
    "pune": (18.52, 73.86),
    "ahmedabad": (23.02, 72.57),
    "jaipur": (26.91, 75.79),
    "lucknow": (26.85, 80.95),
}


def approximate_city_coords(city: str) -> Optional[tuple]:
    return CITY_COORDS.get((city or "").strip().lower())


def lookup_ip_intelligence(ip_str: str) -> Dict[str, Any]:
    """Perform approximate IP geolocation using a legitimate provider when configured."""
    candidate = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError("Invalid IPv4 or IPv6 address.") from exc

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
        raise ValueError("Private, loopback, or reserved IP addresses cannot be geolocated.")

    settings = get_settings()
    token = (settings.IPINFO_TOKEN or "").strip()

    caveats = [
        "IP geolocation provides ONLY approximate city/region/country estimates.",
        "Results can be inaccurate due to VPNs, proxies, mobile carrier CGNAT, and ISP routing.",
        "AETHRIX never provides live tracking or exact physical location of individuals.",
    ]

    if not token:
        return {
            "ip": candidate,
            "provider": "ipinfo.io",
            "available": False,
            "approximate_location": None,
            "detail": "IPINFO_TOKEN is not configured in backend/.env. Set it to query approximate IP geolocation.",
            "caveats": caveats,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    try:
        with httpx.Client(timeout=6.0) as client:
            resp = client.get(f"https://ipinfo.io/{candidate}/json", params={"token": token})
        if resp.status_code != 200:
            return {
                "ip": candidate,
                "provider": "ipinfo.io",
                "available": False,
                "approximate_location": None,
                "detail": f"Provider returned HTTP {resp.status_code}.",
                "caveats": caveats,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        data = resp.json()
        return {
            "ip": candidate,
            "provider": "ipinfo.io",
            "available": True,
            "approximate_location": {
                "city": data.get("city"),
                "region": data.get("region"),
                "country": data.get("country"),
                "org": data.get("org"),
                "timezone": data.get("timezone"),
            },
            "detail": "Approximate ISP/network location retrieved.",
            "caveats": caveats,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as exc:
        return {
            "ip": candidate,
            "provider": "ipinfo.io",
            "available": False,
            "approximate_location": None,
            "detail": f"Geolocation request failed safely: {type(exc).__name__}",
            "caveats": caveats,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
