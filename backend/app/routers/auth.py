"""Hardened authentication routes: Argon2id, rotating refresh tokens, lockout, verification, reset."""

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pymongo.errors import DuplicateKeyError

from app.config import get_settings
from app.database import get_db, log_security_event, sanitize_nosql_input
from app.models.schemas import (
    AuthResponse,
    ForgotPasswordRequest,
    RefreshTokenRequest,
    ResetPasswordRequest,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    VerifyEmailRequest,
)
from app.security import (
    RateLimiter,
    create_access_token,
    generate_secure_token,
    get_current_user,
    hash_password,
    hash_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
auth_limiter = RateLimiter(max_requests=20, window_seconds=60)


def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="aethrix_refresh",
        value=refresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE or settings.is_production,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/api/auth",
    )


def _issue_session_tokens(db, user_id: str, email: str, role: str, request: Request, response: Response) -> tuple[str, str]:
    settings = get_settings()
    session_id = uuid.uuid4().hex
    raw_refresh, refresh_hash = generate_secure_token(32)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    db["user_sessions"].insert_one(
        {
            "token_id": session_id,
            "user_id": user_id,
            "refresh_hash": refresh_hash,
            "revoked": False,
            "ip_address": request.client.host if request.client else None,
            "user_agent": (request.headers.get("user-agent") or "")[:200],
            "created_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        }
    )
    access_token = create_access_token(user_id=user_id, email=email, role=role, session_id=session_id)
    _set_refresh_cookie(response, raw_refresh)
    return access_token, raw_refresh


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED, dependencies=[Depends(auth_limiter)])
def register(payload: UserRegisterRequest, request: Request, response: Response, db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    email = payload.email.strip().lower()
    if db["users"].find_one({"email": email}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    now = datetime.now(timezone.utc)
    _, verify_hash = generate_secure_token(24)
    user_doc = {
        "full_name": payload.full_name.strip(),
        "email": email,
        "password_hash": hash_password(payload.password),
        "role": "user",
        "email_verified": False,
        "email_verify_hash": verify_hash,
        "email_verify_expires": (now + timedelta(hours=24)).isoformat(),
        "failed_login_attempts": 0,
        "locked_until": None,
        "created_at": now.isoformat(),
    }
    try:
        res = db["users"].insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.") from exc

    user_id = str(res.inserted_id)
    access_token, raw_refresh = _issue_session_tokens(db, user_id, email, "user", request, response)
    log_security_event(
        db,
        event_type="user_registered",
        user_id=user_id,
        detail="New user account registered with Argon2id hashing.",
        ip_address=request.client.host if request.client else None,
    )

    settings = get_settings()
    return AuthResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse(
            id=user_id,
            full_name=user_doc["full_name"],
            email=email,
            role="user",
            email_verified=False,
            created_at=user_doc["created_at"],
        ),
    )


@router.post("/login", response_model=AuthResponse, dependencies=[Depends(auth_limiter)])
def login(payload: UserLoginRequest, request: Request, response: Response, db=Depends(get_db)):
    sanitize_nosql_input(payload.model_dump())
    settings = get_settings()
    email = payload.email.strip().lower()
    client_ip = request.client.host if request.client else None
    user = db["users"].find_one({"email": email})

    now = datetime.now(timezone.utc)
    if user and user.get("locked_until"):
        locked_until = datetime.fromisoformat(user["locked_until"])
        if locked_until > now:
            log_security_event(db, "login_blocked_lockout", str(user["_id"]), "Attempt during active lockout.", client_ip, "warning")
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        if user:
            attempts = int(user.get("failed_login_attempts", 0)) + 1
            update_fields: dict = {"failed_login_attempts": attempts}
            if attempts >= settings.MAX_LOGIN_ATTEMPTS:
                update_fields["locked_until"] = (now + timedelta(minutes=settings.LOCKOUT_MINUTES)).isoformat()
                log_security_event(db, "account_locked", str(user["_id"]), f"Locked after {attempts} failed attempts.", client_ip, "high")
            else:
                log_security_event(db, "login_failed", str(user["_id"]), f"Failed login attempt {attempts}.", client_ip, "warning")
            db["users"].update_one({"_id": user["_id"]}, {"$set": update_fields})
        else:
            log_security_event(db, "login_failed_unknown", None, "Failed login for unknown email.", client_ip, "info")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    db["users"].update_one({"_id": user["_id"]}, {"$set": {"failed_login_attempts": 0, "locked_until": None}})
    user_id = str(user["_id"])
    role = user.get("role", "user")
    access_token, raw_refresh = _issue_session_tokens(db, user_id, email, role, request, response)
    log_security_event(db, "login_success", user_id, "Authenticated session created.", client_ip, "info")

    return AuthResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse(
            id=user_id,
            full_name=user.get("full_name", "User"),
            email=email,
            role=role,
            email_verified=user.get("email_verified", False),
            created_at=user.get("created_at"),
        ),
    )


@router.post("/refresh", response_model=AuthResponse, dependencies=[Depends(auth_limiter)])
def refresh_session(
    request: Request,
    response: Response,
    payload: RefreshTokenRequest = RefreshTokenRequest(),
    aethrix_refresh: str | None = Cookie(default=None),
    db=Depends(get_db),
):
    raw_token = payload.refresh_token or aethrix_refresh
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token required.")

    token_hash = hash_token(raw_token)
    session = db["user_sessions"].find_one({"refresh_hash": token_hash})
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")

    client_ip = request.client.host if request.client else None
    if session.get("revoked"):
        # Refresh token reuse detected -> revoke all sessions for this user
        db["user_sessions"].update_many({"user_id": session["user_id"]}, {"$set": {"revoked": True}})
        log_security_event(db, "refresh_token_reuse", session["user_id"], "Revoked all sessions on token reuse.", client_ip, "high")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked due to token reuse.")

    if datetime.fromisoformat(session["expires_at"]) < datetime.now(timezone.utc):
        db["user_sessions"].update_one({"_id": session["_id"]}, {"$set": {"revoked": True}})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")

    # Rotate: revoke old session and issue a new one
    db["user_sessions"].update_one({"_id": session["_id"]}, {"$set": {"revoked": True}})

    from bson import ObjectId

    uid = session["user_id"]
    user = db["users"].find_one({"_id": ObjectId(uid) if ObjectId.is_valid(uid) else uid})
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")

    role = user.get("role", "user")
    access_token, new_refresh = _issue_session_tokens(db, uid, user["email"], role, request, response)
    settings = get_settings()
    return AuthResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse(
            id=uid,
            full_name=user.get("full_name", "User"),
            email=user["email"],
            role=role,
            email_verified=user.get("email_verified", False),
            created_at=user.get("created_at"),
        ),
    )


@router.post("/logout")
def logout_current(request: Request, response: Response, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    db["user_sessions"].update_one({"token_id": current_user["session_id"]}, {"$set": {"revoked": True}})
    response.delete_cookie("aethrix_refresh", path="/api/auth")
    log_security_event(db, "logout", current_user["id"], "Current session revoked.", request.client.host if request.client else None)
    return {"status": "logged_out"}


@router.post("/logout-all")
def logout_all_sessions(request: Request, response: Response, current_user: dict = Depends(get_current_user), db=Depends(get_db)):
    res = db["user_sessions"].update_many({"user_id": current_user["id"], "revoked": False}, {"$set": {"revoked": True}})
    response.delete_cookie("aethrix_refresh", path="/api/auth")
    log_security_event(
        db,
        "logout_all_sessions",
        current_user["id"],
        f"Revoked {res.modified_count} active sessions.",
        request.client.host if request.client else None,
    )
    return {"status": "all_sessions_revoked", "revoked_count": res.modified_count}


@router.post("/verify-email")
def verify_email(payload: VerifyEmailRequest, request: Request, db=Depends(get_db)):
    token_hash = hash_token(payload.token)
    user = db["users"].find_one({"email_verify_hash": token_hash})
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token.")
    if user.get("email_verify_expires") and datetime.fromisoformat(user["email_verify_expires"]) < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Verification token expired.")

    db["users"].update_one(
        {"_id": user["_id"]},
        {"$set": {"email_verified": True, "email_verify_hash": None, "email_verify_expires": None}},
    )
    log_security_event(db, "email_verified", str(user["_id"]), "Email verified.", request.client.host if request.client else None)
    return {"status": "email_verified"}


@router.post("/forgot-password", dependencies=[Depends(auth_limiter)])
def forgot_password(payload: ForgotPasswordRequest, request: Request, db=Depends(get_db)):
    email = payload.email.strip().lower()
    user = db["users"].find_one({"email": email})
    if user:
        _, reset_hash = generate_secure_token(32)
        db["users"].update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "reset_token_hash": reset_hash,
                    "reset_token_expires": (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                }
            },
        )
        log_security_event(db, "password_reset_requested", str(user["_id"]), "Password reset token issued.", request.client.host if request.client else None)
    # Always return generic response to prevent account enumeration
    return {"status": "ok", "message": "If that email is registered, a password reset instruction has been generated."}


@router.post("/reset-password", dependencies=[Depends(auth_limiter)])
def reset_password(payload: ResetPasswordRequest, request: Request, db=Depends(get_db)):
    token_hash = hash_token(payload.token)
    user = db["users"].find_one({"reset_token_hash": token_hash})
    if not user or not user.get("reset_token_expires"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token.")
    if datetime.fromisoformat(user["reset_token_expires"]) < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token expired.")

    uid = str(user["_id"])
    db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "password_hash": hash_password(payload.new_password),
                "reset_token_hash": None,
                "reset_token_expires": None,
                "failed_login_attempts": 0,
                "locked_until": None,
            }
        },
    )
    db["user_sessions"].update_many({"user_id": uid}, {"$set": {"revoked": True}})
    log_security_event(db, "password_reset_completed", uid, "Password reset and all sessions revoked.", request.client.host if request.client else None)
    return {"status": "password_reset_success"}


@router.get("/me", response_model=UserResponse)
def get_me(current_user: dict = Depends(get_current_user)):
    return UserResponse(**current_user)
