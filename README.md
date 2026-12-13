# AETHRIX — AI Cyber Threat Intelligence Platform
**Tagline:** `DETECT. ANALYZE. DEFEND.`  
**Hackathon Problem Statement:** PS11 — Phishing Website Detector

AETHRIX is an end-to-end cybersecurity operations platform combining SSRF-safe URL threat scanning, a trainable scikit-learn phishing classifier, Google Gemini AI structured investigations, UPI/Digital Arrest fraud detection, static Android APK inspection, Identity & Document intelligence, explainable Campaign graphs, GEO SHIELD incident mapping, and ReportLab PDF investigation reports.

---

## 1. Windows & VS Code Setup Guide (Beginner-Friendly)

Open **VS Code** → open folder `c:\Users\DELL\portfolio` → open two terminals (`Terminal -> New Terminal`).

### Terminal 1: Backend (FastAPI + Python + ML + Gemini)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use `.\.venv\Scripts\activate.bat` in Command Prompt.)*

Install dependencies:
```powershell
pip install -r requirements.txt
```

Configure environment variables:
```powershell
copy .env.example .env
```
Open `backend\.env` in VS Code and set:
- **`MONGO_URI`**: Your MongoDB Atlas connection string (`mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority`).
- **`DATABASE_NAME`**: `aethrix`
- **`JWT_SECRET`**: Generate a random secret with:
  ```powershell
  python -c "import secrets; print(secrets.token_hex(32))"
  ```
- **`GEMINI_API_KEY`**: Paste your Google Gemini API key from [Google AI Studio](https://aistudio.google.com/). *(Keep this strictly in `backend/.env` — NEVER put it in `frontend/.env`!)*

Train the scikit-learn phishing URL model:
```powershell
python ml\train_phishing_model.py
```

Start the FastAPI server:
```powershell
uvicorn app.main:app --reload --port 8000
```
Verify backend health at: `http://localhost:8000/api/health` and interactive Swagger docs at `http://localhost:8000/docs`.

---

### Terminal 2: Frontend (React + Vite + Tailwind CSS)

```powershell
cd frontend
copy .env.example .env
npm.cmd install
npm.cmd run dev
```
*(Using `npm.cmd` avoids PowerShell script-signing blocks on Windows.)*

Open your browser to: `http://localhost:5173`

---

## 2. Running Automated Tests

In Terminal 1 (inside `backend/` with `.venv` active):
```powershell
pytest -v
```

Frontend production build check (inside `frontend/`):
```powershell
npm.cmd run build
```

---

## 3. Security & Honesty Guarantees
- **No SSRF:** The URL scanner never fetches or opens user-submitted URLs; private, loopback, link-local, and reserved IPs are blocked.
- **No Fake Safety Claims:** Absence of heuristic indicators never claims a URL is safe.
- **Backend-Only Gemini:** `GEMINI_API_KEY` is never exposed to React/frontend code.
- **No APK Execution:** Uploaded APKs are inspected statically in a temporary file and deleted immediately.
- **Document Privacy:** Uploaded ID documents are analyzed in memory, sensitive numbers (Aadhaar/PAN) are masked, and files are never retained.
