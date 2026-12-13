"""Tests for URL validation, SSRF protections, feature extraction, and risk scoring."""

import pytest

from app.services.url_scanner import analyze_url, extract_url_features, validate_and_normalize_url


def test_ssrf_blocks_loopback_and_private_ips():
    for bad_url in [
        "http://127.0.0.1/admin",
        "http://localhost:8000/secret",
        "http://192.168.1.1/router",
        "http://10.0.0.5/internal",
        "http://169.254.169.254/latest/meta-data",
        "javascript:alert(1)",
        "file:///etc/passwd",
    ]:
        with pytest.raises(ValueError):
            validate_and_normalize_url(bad_url)


def test_url_feature_extraction_and_high_risk_classification():
    result = analyze_url("http://sbi-kyc-update-alert.xyz/login?otp=verify", use_threat_feed=False)
    assert result["risk_level"] in ("Medium", "High")
    assert result["risk_score"] >= 30
    assert result["features"]["uses_https"] is False
    assert result["features"]["suspicious_keywords_count"] >= 2
    assert any(ind["source"] == "heuristic" for ind in result["indicators"])


def test_low_risk_url_never_claims_guaranteed_safety():
    result = analyze_url("https://www.wikipedia.org/wiki/Cybersecurity", use_threat_feed=False)
    assert result["risk_level"] == "Low"
    assert any("never proves" in lim.lower() or "not guarantee" in lim.lower() for lim in result["limitations"] + result["recommended_safety_steps"])
