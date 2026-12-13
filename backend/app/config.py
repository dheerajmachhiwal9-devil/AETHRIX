"""Centralized configuration for AETHRIX backend using Pydantic Settings."""

import os
from functools import lru_cache
from typing import List
from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or backend/.env."""

    APP_NAME: str = "AETHRIX"
    APP_VERSION: str = "1.1.0"
    ENVIRONMENT: str = "development"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Security & JWT (supports both JWT_SECRET and JWT_SECRET_KEY)
    JWT_SECRET_KEY: str = Field(
        default="dev-insecure-change-me-before-production-deployment-64chars",
        validation_alias=AliasChoices("JWT_SECRET", "JWT_SECRET_KEY"),
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    COOKIE_SECURE: bool = False

    # Brute-force protection
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15

    # MongoDB Atlas (supports both Vercel-generated MONGODB_URI and MONGO_URI)
    MONGODB_URI: str = Field(
        default="mongodb://localhost:27017",
        validation_alias=AliasChoices("MONGODB_URI", "MONGO_URI"),
    )

    @field_validator("MONGODB_URI", mode="before")
    @classmethod
    def _prefer_non_empty_mongo_uri(cls, v: str) -> str:
        val = (v or "").strip().strip('"').strip("'")
        if not val or val == "your_mongodb_atlas_connection_string":
            for env_key in ("MONGODB_URI", "MONGO_URI"):
                candidate = (os.environ.get(env_key) or "").strip().strip('"').strip("'")
                if candidate and candidate != "your_mongodb_atlas_connection_string":
                    return candidate
        return val or "mongodb://localhost:27017"
    MONGODB_DB_NAME: str = Field(
        default="aethrix",
        validation_alias=AliasChoices("DATABASE_NAME", "MONGODB_DB_NAME"),
    )
    MONGODB_TLS_REQUIRED: bool = False

    # Google Gemini API (Backend Only)
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    GEMINI_DAILY_QUOTA_PER_USER: int = 50

    # Optional external integrations
    VIRUSTOTAL_API_KEY: str = ""
    IPINFO_TOKEN: str = ""

    # Upload, Request & Retention limits
    MAX_UPLOAD_MB: int = 15
    MAX_REQUEST_BODY_MB: int = 16
    RATE_LIMIT_PER_MINUTE: int = 60
    DATA_RETENTION_DAYS: int = 90

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def gemini_configured(self) -> bool:
        key = (self.GEMINI_API_KEY or "").strip()
        return bool(key and key not in ("YOUR_GEMINI_API_KEY_HERE", "your_gemini_api_key"))

    @property
    def mongo_configured(self) -> bool:
        uri = (self.MONGODB_URI or "").strip()
        if not uri or uri == "your_mongodb_atlas_connection_string":
            return False
        if "localhost:27017" in uri or "127.0.0.1:27017" in uri:
            return False
        return True

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.strip().lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
