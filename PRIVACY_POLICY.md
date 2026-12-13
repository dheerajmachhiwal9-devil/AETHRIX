# AETHRIX Privacy Policy

1. **Data Minimization**: AETHRIX collects only the account details (name, email, Argon2id password hash) and threat indicators you explicitly submit.
2. **Sensitive Identity Documents**: Uploaded ID documents (Aadhaar, PAN, Voter ID, Passport, etc.) are inspected in memory only and are **never** stored on disk or in MongoDB. Detected Aadhaar/PAN numbers are masked before display.
3. **Location Consent**: GEO SHIELD never collects your coordinates without explicit browser permission. Approved coordinates are rounded (~1 km) to protect exact home/work locations.
4. **No Secret Logging**: Passwords, JWTs, refresh tokens, and API keys are never written to `security_events` or application logs.
5. **User Control & Erasure**: Users can revoke all active sessions or permanently delete all stored scans, fraud reports, investigations, incidents, and PDF reports via `DELETE /api/privacy/my-data` (available in the Security Center UI).
