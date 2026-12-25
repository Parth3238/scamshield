"""Application settings from environment variables.

SECRET_KEY is required and must be at least 32 characters long; the app
refuses to start otherwise. Production also requires COOKIE_SECURE=true so
the login cookie is only sent over HTTPS. The secret value is never printed
or logged.
"""

from __future__ import annotations

import os

from app.core.env import load_backend_env

load_backend_env()


def _get_secret_key() -> str:
    value = os.getenv("SECRET_KEY", "")
    if not value:
        raise RuntimeError(
            "SECRET_KEY is not set. Set a random string of at least 32 "
            "characters in the SECRET_KEY environment variable before "
            "starting the app."
        )
    if len(value) < 32:
        raise RuntimeError(
            "SECRET_KEY is too short. It must be at least 32 characters long."
        )
    return value


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name, "")
    if not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a whole number, got {raw!r}.")


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "")
    if not raw.strip():
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise RuntimeError(f"{name} must be true or false, got {raw!r}.")


def _get_environment() -> str:
    value = os.getenv("ENVIRONMENT", "development").strip().lower()
    if value not in ("development", "production"):
        raise RuntimeError(
            "ENVIRONMENT must be 'development' or 'production', "
            f"got {value!r}."
        )
    return value


def _get_cookie_secure(environment: str) -> bool:
    secure = _get_bool("COOKIE_SECURE", False)
    if environment == "production" and not secure:
        raise RuntimeError(
            "COOKIE_SECURE must be true when ENVIRONMENT=production. "
            "Serve ScamShield behind HTTPS/TLS termination and set "
            "COOKIE_SECURE=true so the login cookie is only sent over "
            "HTTPS. Refusing to start with insecure production cookies."
        )
    return secure


SECRET_KEY = _get_secret_key()
ACCESS_TOKEN_MINUTES = _get_int("ACCESS_TOKEN_MINUTES", 60)
ENVIRONMENT = _get_environment()
COOKIE_SECURE = _get_cookie_secure(ENVIRONMENT)


def get_allowed_origins() -> list[str]:
    """Parse ALLOWED_ORIGINS (comma-separated). Empty by default.

    The frontend uses the same-origin /api proxy, so browsers never need
    cross-origin access. Read per call (not cached) so tests can change it.
    """
    raw = os.getenv("ALLOWED_ORIGINS", "")
    return [o.strip() for o in raw.split(",") if o.strip()]
