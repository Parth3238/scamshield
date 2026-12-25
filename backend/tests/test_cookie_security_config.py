"""Startup validation tests for production cookie security settings."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
TEST_SECRET_KEY = "test-only-secret-key-that-is-long-enough-123456"
CONFIG_PROBE = (
    "import app.core.config as config; "
    "print(f'{config.ENVIRONMENT} {config.COOKIE_SECURE}')"
)


def _run_backend_python(
    code: str,
    *,
    environment: str | None = None,
    cookie_secure: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["SCAMSHIELD_DISABLE_DOTENV"] = "1"
    env["SECRET_KEY"] = TEST_SECRET_KEY
    env.pop("ENVIRONMENT", None)
    env.pop("COOKIE_SECURE", None)
    if environment is not None:
        env["ENVIRONMENT"] = environment
    if cookie_secure is not None:
        env["COOKIE_SECURE"] = cookie_secure
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_development_http_defaults_to_non_secure_cookie():
    result = _run_backend_python(CONFIG_PROBE, environment="development")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "development False"


@pytest.mark.parametrize("value", ["false", "0", "no", "off"])
def test_development_http_accepts_explicit_non_secure_cookie(value):
    result = _run_backend_python(
        CONFIG_PROBE, environment="development", cookie_secure=value
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "development False"


def test_environment_defaults_to_development():
    result = _run_backend_python(CONFIG_PROBE)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "development False"


def test_production_accepts_secure_cookie_configuration():
    result = _run_backend_python(
        CONFIG_PROBE, environment="production", cookie_secure="true"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "production True"


def test_production_app_startup_accepts_secure_cookie():
    result = _run_backend_python(
        "import app.main", environment="production", cookie_secure="true"
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("value", [None, "", "false", "0", "no", "off"])
def test_production_rejects_missing_or_insecure_cookie(value):
    result = _run_backend_python(
        CONFIG_PROBE, environment="production", cookie_secure=value
    )
    assert result.returncode != 0
    assert "COOKIE_SECURE must be true when ENVIRONMENT=production" in result.stderr
    assert "HTTPS/TLS termination" in result.stderr
    assert "Refusing to start with insecure production cookies" in result.stderr


def test_production_app_startup_rejects_insecure_cookie():
    result = _run_backend_python(
        "import app.main", environment="production", cookie_secure="false"
    )
    assert result.returncode != 0
    assert "COOKIE_SECURE must be true when ENVIRONMENT=production" in result.stderr


@pytest.mark.parametrize("value", ["maybe", "secure", "2"])
def test_invalid_cookie_secure_value_is_rejected(value):
    result = _run_backend_python(
        CONFIG_PROBE, environment="production", cookie_secure=value
    )
    assert result.returncode != 0
    assert "COOKIE_SECURE must be true or false" in result.stderr
