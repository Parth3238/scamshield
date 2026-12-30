"""Register, login, logout and /me endpoints."""

from __future__ import annotations

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.deps import COOKIE_NAME, get_current_user
from app.core.client_ip import client_ip
from app.core.config import ACCESS_TOKEN_MINUTES, COOKIE_SECURE
from app.core.database import get_db
from app.core.rate_limit import build_limiter
from app.core.security import (
    DUMMY_HASH,
    TokenRevocationUnavailable,
    create_access_token,
    decode_access_token_claims,
    hash_password,
    is_access_token_revoked,
    revoke_access_token,
    verify_password,
)
from app.models.db_models import User
from app.schemas.auth import LoginRequest, MessageOut, RegisterRequest, UserOut

router = APIRouter()

REGISTER_MSG = "If this email can be registered, your account is created"
LOGIN_FAILED_MSG = "Invalid email or password"
RATE_LIMIT_MSG = "Too many failed login attempts. Try again later."
REGISTER_RATE_LIMIT_MSG = "Too many registration attempts. Try again later."

# Login attempts: Redis-backed when REDIS_URL is set (shared across
# processes), in-memory otherwise. Redis keys are hashed, so raw IPs never
# reach Redis. Throttled per canonical client IP (not per email) so changing
# the email, casing/whitespace, malformed payloads, or trailing-slash paths
# cannot mint a fresh bucket.
login_limiter = build_limiter(5, 15 * 60, scope="login")

LOGIN_PATH = "/api/auth/login"


def _login_rate_key(request: Request) -> str:
    return f"ip:{client_ip(request)}"


class LoginThrottleMiddleware:
    """Throttle login attempts per client IP before body validation.

    Runs around every POST to the login endpoint (including trailing-slash
    variants) so malformed requests that fail validation still count as failed
    login attempts. A blocked request gets the same 429 response shape as
    before. Failed 4xx responses record one failure; successful logins do not
    reset the IP-wide failure window, because otherwise anyone with one valid
    account could clear the counter and bypass the throttle for other accounts.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        method = (scope.get("method") or "").upper()
        path = scope.get("path") or ""
        if method != "POST" or path.rstrip("/") != LOGIN_PATH:
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        key = _login_rate_key(request)
        blocked, retry_after = await run_in_threadpool(
            login_limiter.is_blocked, key
        )
        if blocked:
            response = JSONResponse(
                status_code=429,
                content={"detail": RATE_LIMIT_MSG},
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return

        recorded = False

        async def send_wrapper(message: Message) -> None:
            nonlocal recorded
            if (
                not recorded
                and message.get("type") == "http.response.start"
                and 400 <= int(message.get("status", 0)) < 500
                and message.get("status") != 429
            ):
                recorded = True
                await run_in_threadpool(login_limiter.record_failure, key)
            await send(message)

        await self.app(scope, receive, send_wrapper)

# Registration attempts: 5 per hour per client IP, with the same shared
# Redis-backed limiter (in-memory fallback) as the other endpoints.
REGISTER_PER_HOUR = 5
register_limiter = build_limiter(REGISTER_PER_HOUR, 60 * 60, scope="register")


@router.post("/api/auth/register", response_model=MessageOut)
def register(
    req: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    rate_key = f"ip:{ip}"
    blocked, retry_after = register_limiter.is_blocked(rate_key)
    if blocked:
        raise HTTPException(
            status_code=429,
            detail=REGISTER_RATE_LIMIT_MSG,
            headers={"Retry-After": str(retry_after)},
        )
    register_limiter.record_hit(rate_key)
    email = (req.email or "").strip().lower()
    existing = db.query(User).filter(User.email == email).first()
    if existing is not None:
        # Same generic reply, plus a dummy hash so timing looks similar.
        hash_password("dummy-password-for-timing-equality")
        return MessageOut(message=REGISTER_MSG)
    # Role is always "user" here; admins are created with scripts/create_admin.py.
    db.add(
        User(
            email=email,
            password_hash=hash_password(req.password),
            role="user",
            is_active=True,
        )
    )
    try:
        db.commit()
    except IntegrityError:
        # Two requests raced for the same email: same generic reply.
        db.rollback()
    return MessageOut(message=REGISTER_MSG)


@router.post("/api/auth/login", response_model=UserOut)
def login(
    req: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    email = (req.email or "").strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if user is None:
        # Dummy check so unknown emails cost the same time as wrong passwords.
        verify_password(DUMMY_HASH, req.password)
        ok = False
    elif not user.is_active:
        verify_password(user.password_hash, req.password)
        ok = False
    else:
        ok = verify_password(user.password_hash, req.password)
    if not ok or user is None:
        raise HTTPException(status_code=401, detail=LOGIN_FAILED_MSG)
    token = create_access_token(user.id)
    try:
        already_revoked = is_access_token_revoked(token)
    except TokenRevocationUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication temporarily unavailable",
            headers={"Retry-After": "1"},
        ) from exc
    if already_revoked:
        raise HTTPException(
            status_code=503,
            detail="Authentication temporarily unavailable",
            headers={"Retry-After": "1"},
        )
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=ACCESS_TOKEN_MINUTES * 60,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        path="/",
    )
    return UserOut(id=user.id, email=user.email, role=user.role)


@router.post("/api/auth/logout", response_model=MessageOut)
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        try:
            _, expires_at = decode_access_token_claims(token)
        except jwt.PyJWTError:
            pass
        else:
            try:
                revoke_access_token(token, expires_at)
            except TokenRevocationUnavailable as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Authentication temporarily unavailable",
                    headers={"Retry-After": "1"},
                ) from exc
    response.delete_cookie(COOKIE_NAME, path="/")
    return MessageOut(message="Logged out")


@router.get("/api/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return UserOut(id=user.id, email=user.email, role=user.role)
