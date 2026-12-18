"""Resolve and load the backend dotenv file independently of the working directory."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BACKEND_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


def load_backend_env() -> bool:
    """Load backend/.env without overriding explicitly provided environment."""
    if os.getenv("SCAMSHIELD_DISABLE_DOTENV", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    ):
        return False
    return load_dotenv(dotenv_path=BACKEND_ENV_FILE, override=False)
