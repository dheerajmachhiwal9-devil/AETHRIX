# AETHRIX Security Test Plan & Execution

## Test Suites
- `backend/tests/test_security.py`:
  1. Unauthorized API access & expired/invalid JWT rejection (`401`)
  2. Refresh token rotation & token-reuse session revocation
  3. Cross-user IDOR isolation on scans (`404`)
  4. Brute-force login lockout (`423`)
  5. NoSQL injection rejection (`400`/`422`)
  6. Malicious file upload magic-byte rejection & path traversal rejection (`400`)
  7. SSRF cloud metadata (`169.254.169.254`, `metadata.google.internal`) & unsafe redirect validation
  8. CORS allowlist enforcement, security headers, and no secret leakage
  9. Admin RBAC (`403` for standard users, `200` for admins) & privacy data deletion
- `backend/tests/test_url_scanner.py`, `test_auth_and_db.py`, `test_gemini_and_fraud.py`, `test_api_and_reports.py`: Functional & edge-case coverage.

## How to Run
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest tests -v
```
