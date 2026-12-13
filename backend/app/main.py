"""AETHRIX FastAPI Application Entrypoint with Security Headers, Body Limits, and Safe Errors."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.config import get_settings
from app.database import check_db_health, init_indexes
from app.routers import admin, ai, auth, campaigns, dashboard, fraud, geo, modules, reports, scans, security_center
from app.services.ml_model import load_model_and_metrics


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_model_and_metrics()
    try:
        init_indexes()
    except Exception:
        pass
    yield


settings = get_settings()

app = FastAPI(
    title="AETHRIX — AI Cyber Threat Intelligence Platform",
    description="DETECT. ANALYZE. DEFEND. Hardened Backend REST API.",
    version=settings.APP_VERSION,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers_and_size_limit(request: Request, call_next):
    max_bytes = settings.MAX_REQUEST_BODY_MB * 1024 * 1024
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > max_bytes:
        return JSONResponse(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            content={"detail": f"Request body exceeds limit of {settings.MAX_REQUEST_BODY_MB} MB."},
        )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self), camera=(), microphone=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.exception_handler(PyMongoError)
async def database_exception_handler(request: Request, exc: PyMongoError):
    """Return safe 503 when MongoDB Atlas is unreachable without leaking credentials."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database service is temporarily unavailable. Check MONGO_URI in backend/.env."},
    )


@app.exception_handler(Exception)
async def safe_global_exception_handler(request: Request, exc: Exception):
    """Never expose internal stack traces, secrets, or DB details in unhandled errors."""
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected internal error occurred. Please try again safely."},
    )


@app.get("/api/health", tags=["Health"])
def health_check():
    db_status = check_db_health()
    return {
        "status": "ok" if db_status.get("connected") else "degraded",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "gemini_configured": settings.gemini_configured,
        "gemini_model": settings.GEMINI_MODEL,
        "database": db_status,
    }


app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(scans.router)
app.include_router(ai.router)
app.include_router(fraud.router)
app.include_router(modules.router)
app.include_router(campaigns.router)
app.include_router(geo.router)
app.include_router(reports.router)
app.include_router(security_center.router)
app.include_router(admin.router)
