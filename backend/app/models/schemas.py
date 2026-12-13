"""Pydantic request/response schemas with strict validation."""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, EmailStr, Field


# --- Authentication ---
class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class RefreshTokenRequest(BaseModel):
    refresh_token: Optional[str] = None


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128)


class UserResponse(BaseModel):
    id: str
    full_name: str
    email: EmailStr
    role: str = "user"
    email_verified: bool = False
    created_at: Optional[str] = None


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


# --- URL Scanner ---
class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    use_threat_feed: bool = True


# --- Gemini AI Investigation ---
class InvestigateRequest(BaseModel):
    scan_id: Optional[str] = None
    indicator_type: Literal["url", "message", "fraud", "apk", "identity", "document", "general"] = "url"
    subject: str = Field(..., min_length=2, max_length=4000)
    context: Optional[Dict[str, Any]] = None
    question: Optional[str] = Field(default=None, max_length=1500)


class AnalyzeMessageRequest(BaseModel):
    message_text: str = Field(..., min_length=5, max_length=8000)
    channel: Literal["sms", "email", "whatsapp", "other"] = "sms"


class StructuredGeminiInvestigation(BaseModel):
    threat_type: str
    severity: Literal["Low", "Medium", "High", "Uncertain"]
    summary: str
    evidence_explanation: List[str]
    limitations: List[str]
    safety_action_plan: List[str]
    reporting_guidance: str


# --- Fraud / Scam Modules ---
class FraudAnalyzeRequest(BaseModel):
    category: Literal["upi_financial", "digital_arrest", "investment_scam", "general_fraud"] = "upi_financial"
    message_text: str = Field(..., min_length=5, max_length=8000)
    sender_info: Optional[str] = Field(default=None, max_length=300)
    amount_mentioned: Optional[str] = Field(default=None, max_length=100)


# --- GEO SHIELD ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=160)
    category: Literal[
        "phishing",
        "upi_fraud",
        "digital_arrest",
        "investment_scam",
        "identity_impersonation",
        "malicious_apk",
        "other",
    ]
    description: str = Field(..., min_length=10, max_length=2000)
    city: str = Field(..., min_length=2, max_length=100)
    state_region: Optional[str] = Field(default=None, max_length=100)
    latitude: Optional[float] = Field(default=None, ge=-90, le=90)
    longitude: Optional[float] = Field(default=None, ge=-180, le=180)
    location_consent: bool = False


# --- Reports ---
class ReportGenerateRequest(BaseModel):
    investigation_id: Optional[str] = None
    scan_id: Optional[str] = None
    title: Optional[str] = Field(default="AETHRIX Threat Investigation Report", max_length=200)
