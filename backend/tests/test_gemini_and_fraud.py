"""Tests for Gemini AI graceful fallback, mocked structured output, and fraud analyzers."""

from app.services import gemini_service
from app.services.fraud_analyzer import analyze_fraud_text


def test_fraud_analyzer_detects_upi_and_digital_arrest():
    upi_res = analyze_fraud_text(
        "Scan this QR code and enter your UPI PIN to receive Rs 5000 cashback refund immediately.",
        category="upi_financial",
    )
    assert upi_res["risk_level"] == "High"
    assert upi_res["indicator_count"] >= 2

    arrest_res = analyze_fraud_text(
        "This is CBI Cyber Police. Your Aadhaar is linked to money laundering. Stay on video call for digital arrest and transfer Rs 50000 to RBI verification account immediately.",
        category="digital_arrest",
    )
    assert arrest_res["risk_level"] == "High"
    assert any(ind["rule"] == "digital_arrest_threat" for ind in arrest_res["matched_indicators"])


def test_gemini_missing_key_graceful_fallback(client, auth_headers, monkeypatch):
    monkeypatch.setattr(gemini_service, "_get_genai_client", lambda: (None, "gemini-2.5-flash"))

    resp = client.post(
        "/api/investigate",
        headers=auth_headers,
        json={
            "indicator_type": "url",
            "subject": "http://sbi-kyc-update.xyz/login",
            "question": "Why is this suspicious?",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ai_available"] is False
    assert "GEMINI_API_KEY" in body["error"]
