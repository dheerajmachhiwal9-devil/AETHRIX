# AETHRIX Data Retention Policy

| Data Category | Storage Location | Default Retention | Deletion / Cleanup |
|---|---|---|---|
| User Account (`users`) | MongoDB `users` | Until account deletion | User-initiated or admin retention review |
| Active/Revoked Sessions (`user_sessions`) | MongoDB `user_sessions` | 7 days (`REFRESH_TOKEN_EXPIRE_DAYS`) | Revoked on logout/reuse; purged by retention job |
| URL Scans (`scan_history`) | MongoDB `scan_history` | 90 days (`DATA_RETENTION_DAYS`) | User `DELETE /api/scans/{id}`, `DELETE /api/privacy/my-data`, or admin `/api/admin/retention-cleanup` |
| Fraud & AI Investigations | MongoDB `fraud_reports`, `investigations` | 90 days (`DATA_RETENTION_DAYS`) | User `DELETE /api/privacy/my-data` or admin cleanup |
| Uploaded APKs | Temporary OS file during request | 0 seconds post-request | Deleted immediately in `try...finally` |
| Uploaded Identity Documents | Process memory only | 0 seconds post-request | Never written to disk or DB |
| Security Audit Logs (`security_events`) | MongoDB `security_events` | 90+ days | Reviewed by admins; contains no secrets/passwords |
