# AETHRIX Production Security Checklist

- [ ] Set `ENVIRONMENT=production` in `backend/.env` (disables `/docs` & `/redoc`, enables HSTS).
- [ ] Generate a unique 64-char `JWT_SECRET_KEY` (`python -c "import secrets; print(secrets.token_hex(32))"`).
- [ ] Set `COOKIE_SECURE=true` and serve both frontend (Vercel) and backend (Render) exclusively over HTTPS.
- [ ] Configure `CORS_ORIGINS` to your exact production frontend origin (never `*`).
- [ ] Use MongoDB Atlas `mongodb+srv://` with `MONGODB_TLS_REQUIRED=true`, least-privilege DB user, and IP allowlisting.
- [ ] Keep `GEMINI_API_KEY` exclusively in backend environment variables (never in `frontend/.env`).
- [ ] Schedule periodic runs of `/api/admin/retention-cleanup` and MongoDB Atlas automated backups.
- [ ] Run `pytest tests -v` and `npm.cmd run build` before every deployment.
