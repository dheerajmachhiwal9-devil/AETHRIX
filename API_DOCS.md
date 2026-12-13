# AETHRIX REST API Documentation

Interactive OpenAPI/Swagger documentation is also available at `http://localhost:8000/docs` when running the backend.

## Health
- `GET /api/health` — Returns API status, Gemini configuration boolean, and MongoDB connection status.

## Authentication
- `POST /api/auth/register` — Register a new analyst account (`full_name`, `email`, `password`).
- `POST /api/auth/login` — Authenticate and receive JWT `access_token`.
- `GET /api/auth/me` — Return current authenticated user (requires `Authorization: Bearer <token>`).

## Dashboard (Protected)
- `GET /api/dashboard/stats` — Aggregated counts computed from stored user scans, fraud analyses, investigations, and incidents.
- `GET /api/dashboard/recent` — Latest 5 scans, investigations, and incident reports for the current user.

## URL Threat Scanner (Protected)
- `POST /api/scan` — Validate & normalize URL (with SSRF checks), extract features, run ML model, optionally query VirusTotal, and persist scan.
- `GET /api/scans?page=1&limit=10` — Paginated scan history for current user.
- `GET /api/scans/{scan_id}` — Detailed scan result by ID.

## Gemini AI Investigation Engine (Protected)
- `POST /api/investigate` — Structured JSON threat investigation (supports `scan_id`, `subject`, `question`).
- `POST /api/analyze-message` — Combined heuristic + Gemini structured analysis of SMS/Email/WhatsApp messages.

## Fraud & Scam Modules (Protected)
- `POST /api/fraud/analyze` — Analyze `upi_financial`, `digital_arrest`, or `investment_scam` text.

## Threat Modules (Protected)
- `POST /api/apk/analyze` — Multipart `.apk` upload for safe static metadata & permission analysis.
- `POST /api/identity/report` — Multipart form assessment of fake social profiles with optional evidence image.
- `POST /api/document/analyze` — Multipart document inspection (metadata, optional OCR with Aadhaar/PAN masking, zero retention).

## Campaign Detection (Protected)
- `GET /api/campaigns` — Explainable threat relationship clusters from user indicators.
- `GET /api/campaigns/{campaign_id}` — Single campaign graph with nodes and edge `link_reason`.

## GEO SHIELD (Protected)
- `POST /api/incidents` — Consent-based incident reporting (coordinates rounded for privacy).
- `GET /api/incidents/map` — Map markers distinguishing `user_report` vs `demonstration_sample`, with `city` & `category` filters.
- `GET /api/geo/ip-intelligence?ip=<ip>` — Approximate IP geolocation when `IPINFO_TOKEN` is configured.

## PDF Reports (Protected)
- `POST /api/reports/generate` — Create a persisted report from a real `scan_id` or `investigation_id`.
- `GET /api/reports` — List user's generated reports.
- `GET /api/reports/{report_id}?format=pdf` — Download ReportLab-generated PDF (or `?format=json` for metadata).
