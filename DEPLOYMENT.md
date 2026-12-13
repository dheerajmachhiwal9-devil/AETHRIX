# AETHRIX Deployment Guide

## 1. Database: MongoDB Atlas
1. Create a free M0 cluster on [MongoDB Atlas](https://www.mongodb.com/atlas).
2. Create a database user and allow network access (or your Render outbound IPs).
3. Copy the connection string (`mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority`).

## 2. Backend: Render (Python / FastAPI)
1. Push your repository to GitHub (`.gitignore` excludes `.env`, `.venv`, `node_modules`).
2. Create a **Web Service** on Render pointing to the `backend` root directory.
3. **Build Command:**
   ```bash
   pip install -r requirements.txt && python ml/train_phishing_model.py
   ```
4. **Start Command:**
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port $PORT
   ```
5. **Environment Variables on Render:**
   - `MONGODB_URI` = your Atlas URI
   - `MONGODB_DB_NAME` = `aethrix_db`
   - `JWT_SECRET_KEY` = 64-char random hex secret
   - `GEMINI_API_KEY` = your Google AI Studio key
   - `GEMINI_MODEL` = `gemini-2.5-flash`
   - `CORS_ORIGINS` = `https://your-vercel-app.vercel.app`

## 3. Frontend: Vercel (React + Vite)
1. Import the repository into Vercel and set **Root Directory** to `frontend`.
2. **Build Command:** `npm run build`
3. **Output Directory:** `dist`
4. **Environment Variable on Vercel:**
   - `VITE_API_BASE_URL` = `https://your-render-backend.onrender.com`
