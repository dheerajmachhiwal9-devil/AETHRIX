# AETHRIX — 5-Minute Hackathon Demo Script

## 0:00 – 0:45 | Problem & Impact (20% Judging)
- Introduce **AETHRIX (DETECT. ANALYZE. DEFEND.)** built for PS11.
- Highlight real-world Indian cyber threats: fake KYC phishing links, UPI QR/collect scams, Digital Arrest video-call extortion, and malicious `.apk` files shared on WhatsApp.

## 0:45 – 1:45 | Live URL Threat Scanner + ML + SSRF Safety
- Log in to the SOC Dashboard (show real zeroed/live MongoDB metrics).
- Submit a phishing URL (e.g., `http://sbi-kyc-update-alert.xyz/login?otp=verify`) in **URL Threat Scanner**.
- Point out the 0–100 risk score, separate `heuristic` vs `ml_model` indicators, and SSRF protection (never opening the target URL).

## 1:45 – 3:00 | Google Gemini AI Investigation Engine (20% Judging)
- Click **Investigate with Gemini AI** directly from the scan result.
- Show the **structured JSON output**: Threat Type, Severity, Evidence Explanation, Explicit Limitations, and Safety Action Plan.
- Ask a **follow-up question** in the assistant ("What should I do if I already entered my OTP?").
- Switch to **Fraud Message Analysis** and paste a Digital Arrest / UPI QR scam message.

## 3:00 – 4:15 | Defense Suite: APK, Campaign Graph & GEO SHIELD (15% Innovation + 15% UI/UX)
- Show **APK Static Analyzer** (SHA-256, SMS+Internet permission alerts, zero execution).
- Open **Campaign Graph** to show explainable links between scanned URLs and domains.
- Open **GEO SHIELD** Leaflet map showing consent-based user reports vs clearly labelled `[DEMO SAMPLE]` markers.

## 4:15 – 5:00 | PDF Report & Gov Cyber Safety Center (10% Tech + 10% Demo)
- Click **Generate PDF Report** and open the downloaded ReportLab PDF containing the Investigation ID, evidence, Gemini summary, limitations, and `1930` / `cybercrime.gov.in` guidance.
- Conclude with automated Pytest verification & deployment readiness (Vercel + Render + MongoDB Atlas).
