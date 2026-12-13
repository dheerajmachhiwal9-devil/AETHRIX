"""Tests for GEO SHIELD, Campaigns, APK validation, and PDF Report generation."""

import io
import zipfile


def test_geo_shield_and_campaigns_and_pdf_report(client, auth_headers):
    # 1. Create a scan
    scan_resp = client.post(
        "/api/scan",
        headers=auth_headers,
        json={"url": "http://hdfc-kyc-verify.tk/login", "use_threat_feed": False},
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    # 2. Campaigns should reflect the scan
    camp_resp = client.get("/api/campaigns", headers=auth_headers)
    assert camp_resp.status_code == 200
    assert camp_resp.json()["total"] >= 1

    # 3. GEO SHIELD incident creation & map
    inc_resp = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={
            "title": "Fake KYC SMS",
            "category": "phishing",
            "description": "Received suspicious KYC update SMS asking for OTP.",
            "city": "Mumbai",
            "location_consent": False,
        },
    )
    assert inc_resp.status_code == 201

    map_resp = client.get("/api/incidents/map", headers=auth_headers)
    assert map_resp.status_code == 200
    assert map_resp.json()["real_count"] == 1
    assert map_resp.json()["demo_count"] >= 1

    # 4. Generate & download PDF report
    gen_resp = client.post(
        "/api/reports/generate",
        headers=auth_headers,
        json={"scan_id": scan_id, "title": "Test Investigation Report"},
    )
    assert gen_resp.status_code == 201
    report_id = gen_resp.json()["report_id"]

    pdf_resp = client.get(f"/api/reports/{report_id}?format=pdf", headers=auth_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")


def test_apk_static_analyzer_valid_zip(client, auth_headers):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "com.fake.banker android.permission.READ_SMS android.permission.INTERNET")
        zf.writestr("classes.dex", b"dex\n035\x00")
    buf.seek(0)

    resp = client.post(
        "/api/apk/analyze",
        headers=auth_headers,
        files={"file": ("suspicious.apk", buf.read(), "application/vnd.android.package-archive")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] in ("Medium", "High")
    assert len(data["sha256"]) == 64
