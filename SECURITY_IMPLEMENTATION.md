# AETHRIX Security Implementation

## 1. Authentication & Sessions (`backend/app/security.py`, `backend/app/routers/auth.py`)
- **Argon2id Hashing**: Uses `argon2.PasswordHasher` (`time_cost=3`, `memory_cost=65536`, `parallelism=2`).
- **Short-Lived Access + Rotating Refresh Tokens**: Access JWTs expire in 15 minutes (`ACCESS_TOKEN_EXPIRE_MINUTES=15`). Refresh tokens (7 days) are stored SHA-256 hashed in `user_sessions` and rotated on every `/api/auth/refresh` call. Reuse of a revoked refresh token revokes all active sessions for that user.
- **Brute-Force Protection**: Accounts lock for `LOCKOUT_MINUTES` (15) after `MAX_LOGIN_ATTEMPTS` (5) failed logins, alongside per-IP rate limiting.
- **Verification & Password Reset**: Single-use SHA-256 hashed tokens with expiration (`/api/auth/verify-email`, `/api/auth/forgot-password`, `/api/auth/reset-password`).

## 2. Database & Access Control (`backend/app/database.py`, `backend/app/routers/admin.py`)
- **Collections**: `users`, `user_sessions`, `scan_history`, `fraud_reports`, `investigations`, `security_events`, `incident_reports`, `threat_indicators`, `threat_campaigns`, `reports`.
- **IDOR Prevention**: Every read/delete filters by `{"_id": oid, "user_id": current_user["id"]}`.
- **NoSQL Injection Guards**: `sanitize_nosql_input()` rejects `$`-prefixed operator keys; `parse_object_id()` validates ObjectIds.
- **TLS**: Enforced automatically for `mongodb+srv://` or when `MONGODB_TLS_REQUIRED=true`.
- **RBAC**: `require_admin` checks `role == "admin"` from the database; all admin actions are recorded in `security_events`.

## 3. API, SSRF, Gemini & Upload Hardening
- **Security Headers & Body Limit**: Middleware in `main.py` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and `Strict-Transport-Security` (production).
- **SSRF**: Blocks private, loopback, link-local, reserved IPs, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`); passive URL analysis never fetches arbitrary user URLs.
- **Gemini AI**: Backend-only `GEMINI_API_KEY`, `<UNTRUSTED_DATA>` prompt-injection delimiters, Pydantic schema validation, and `GEMINI_DAILY_QUOTA_PER_USER` enforcement.
- **File Uploads**: Magic-byte signature validation, path traversal rejection, random UUID filenames, zero APK execution, and in-memory document processing.
