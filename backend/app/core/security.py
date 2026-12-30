"""Password hashing (argon2) and login tokens (JWT, HS256)."""

from __future__ import annotations

import datetime
import hashlib
import logging
import math
import os
import secrets
import threading
import time
from collections.abc import Callable
from typing import NoReturn

import jwt
import redis
from argon2 import PasswordHasher

from app.core.config import ACCESS_TOKEN_MINUTES, ENVIRONMENT, SECRET_KEY
from app.core.rate_limit import RedisUnavailable, get_redis_client

_ph = PasswordHasher()
_auth_logger = logging.getLogger("scamshield.auth")
_REVOCATION_KEY_PREFIX = "ss:auth:revoked"

# A precomputed argon2 hash used only for dummy verification when an email
# does not exist, so unknown emails take the same time as wrong passwords.
DUMMY_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$LPGV/9+6Fz6zR8qsz+EMgA"
    "$HdtCQ94s4ZWDMz+7Qvy0Majxq4F5gjjf+RIinO+/hZI"
)


def hash_password(password: str) -> str:
    """Hash a password with argon2. The hash goes in the database, never the password."""
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Return True only when the password matches the stored argon2 hash."""
    try:
        return _ph.verify(password_hash, password)
    except Exception:
        # Wrong password, damaged hash, or anything unexpected: just say no.
        return False


def create_access_token(user_id: str, minutes: int | None = None) -> str:
    """Create a short-lived JWT with a unique session identifier."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lifetime = datetime.timedelta(
        minutes=ACCESS_TOKEN_MINUTES if minutes is None else minutes
    )
    payload = {
        "sub": user_id,
        "iat": int(now.timestamp()),
        "exp": int((now + lifetime).timestamp()),
        "jti": secrets.token_urlsafe(32),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_access_token_claims(token: str) -> tuple[str, float]:
    """Return the user id and expiration after verifying the JWT."""
    payload = jwt.decode(
        token,
        SECRET_KEY,
        algorithms=["HS256"],
        options={"require": ["sub", "exp", "iat"]},
    )
    sub = payload.get("sub")
    if not sub or not isinstance(sub, str):
        raise jwt.InvalidTokenError("missing subject")
    expires_at = payload.get("exp")
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise jwt.InvalidTokenError("invalid expiration")
    try:
        expiration = float(expires_at)
    except (OverflowError, ValueError) as exc:
        raise jwt.InvalidTokenError("invalid expiration") from exc
    if not math.isfinite(expiration):
        raise jwt.InvalidTokenError("invalid expiration")
    return sub, expiration


def decode_access_token(token: str) -> str:
    """Return the user id (sub) or raise when the token is expired or tampered."""
    user_id, _ = decode_access_token_claims(token)
    return user_id


class TokenRevocationUnavailable(RuntimeError):
    """Raised when revocation state cannot be checked or saved safely."""


class TokenRevocationStore:
    """Store token hashes with expiry, using Redis or process-local memory."""

    def __init__(
        self,
        client=None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._client = client
        self._clock = clock
        self._memory_expirations: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @classmethod
    def _redis_key(cls, token: str) -> str:
        return f"{_REVOCATION_KEY_PREFIX}:{cls._digest(token)}"

    def _prune_memory(self, now: float) -> None:
        expired = [
            digest
            for digest, expires_at in self._memory_expirations.items()
            if expires_at <= now
        ]
        for digest in expired:
            del self._memory_expirations[digest]

    def revoke(self, token: str, expires_at: float) -> None:
        now = self._clock()
        ttl_ms = math.ceil((expires_at - now) * 1000)
        if ttl_ms <= 0:
            return

        if self._client is not None:
            try:
                stored = self._client.set(
                    self._redis_key(token),
                    "1",
                    px=ttl_ms,
                )
            except redis.exceptions.RedisError as exc:
                self._raise_unavailable(exc)
            if not stored:
                raise TokenRevocationUnavailable(
                    "Redis did not confirm the token revocation"
                )
            return

        digest = self._digest(token)
        with self._lock:
            self._prune_memory(now)
            self._memory_expirations[digest] = expires_at

    def is_revoked(self, token: str) -> bool:
        if self._client is not None:
            try:
                return bool(self._client.exists(self._redis_key(token)))
            except redis.exceptions.RedisError as exc:
                self._raise_unavailable(exc)

        digest = self._digest(token)
        now = self._clock()
        with self._lock:
            self._prune_memory(now)
            return self._memory_expirations.get(digest, 0) > now

    @staticmethod
    def _raise_unavailable(exc: Exception) -> NoReturn:
        _auth_logger.warning(
            "token revocation Redis unavailable (%s)",
            type(exc).__name__,
        )
        raise TokenRevocationUnavailable(
            "Token revocation storage is unavailable"
        ) from exc


_development_revocation_store = TokenRevocationStore()


def _token_revocation_store() -> TokenRevocationStore:
    if os.getenv("REDIS_URL", "").strip():
        try:
            return TokenRevocationStore(client=get_redis_client())
        except (RedisUnavailable, ValueError) as exc:
            _auth_logger.warning(
                "token revocation Redis configuration unavailable (%s)",
                type(exc).__name__,
            )
            raise TokenRevocationUnavailable(
                "Token revocation storage is unavailable"
            ) from exc
    if ENVIRONMENT == "development":
        return _development_revocation_store
    raise TokenRevocationUnavailable(
        "REDIS_URL is required for token revocation outside development"
    )


def revoke_access_token(token: str, expires_at: float) -> None:
    _token_revocation_store().revoke(token, expires_at)


def is_access_token_revoked(token: str) -> bool:
    return _token_revocation_store().is_revoked(token)
