# AETHRIX Security Audit Report

## 1. Scope
Full-stack source inspection of the AETHRIX backend (`FastAPI`, `PyMongo`, `Scikit-learn`, `google-genai`, `ReportLab`) and React frontend (`Vite`, `Axios`, `Tailwind CSS`).

## 2. Vulnerabilities Identified Prior to Hardening
1. **Password Hashing & Token Lifetime**: Initial implementation used `bcrypt` with 24-hour JWTs and lacked refresh token rotation, revocation, and brute-force lockout.
2. **Session Management & RBAC**: No `user_sessions` tracking, no logout-all-devices, and no server-side `admin` role enforcement or audit log collection (`security_events`).
3. **API & HTTP Headers**: Missing `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`, and request body size limit middleware; CORS used wildcard methods/headers.
4. **SSRF & Cloud Metadata**: Initial scanner blocked private/loopback IPs but lacked explicit cloud metadata IP/hostname blocklists (`169.254.169.254`, `metadata.google.internal`) and redirect validation helpers.
5. **Upload Validation**: Checked file extensions without verifying binary magic bytes (`PK`, PNG, JPEG, WEBP, `%PDF-`) or assigning randomized server-side filenames.
6. **Gemini Prompt Injection & Quotas**: Untrusted input was passed in JSON without explicit `<UNTRUSTED_DATA>` boundaries or per-user daily AI request quotas.
7. **Privacy & Erasure**: Missing user-initiated data deletion endpoint (`DELETE /api/privacy/my-data`) and admin retention cleanup.

## 3. Remediations Applied & Remaining Unresolved Items
- **Remediated**: All 7 areas above were fixed in code and verified with automated tests.
- **Unresolved / Operational Dependencies**:
  - `JWT_SECRET_KEY`, `GEMINI_API_KEY`, and `MONGODB_URI` must be provisioned securely by the operator in production environment variables.
  - Local development runs over HTTP (`COOKIE_SECURE=false`); HTTPS termination must be enabled on Vercel/Render in production.
  - No system is 100% secure; periodic dependency scanning (`pip-audit`, `npm audit`) is recommended before production release.
