from __future__ import annotations

import os
from pathlib import Path

from app.core import env as env_config


def test_backend_dotenv_path_is_absolute_and_based_on_source_location():
    assert env_config.BACKEND_ENV_FILE == (
        Path(__file__).resolve().parents[1] / ".env"
    )
    assert env_config.BACKEND_ENV_FILE.is_absolute()


def test_backend_dotenv_load_is_independent_of_current_directory(
    monkeypatch, tmp_path
):
    env_file = tmp_path / "backend.env"
    env_file.write_text(
        "SCAMSHIELD_DOTENV_TEST_VALUE=loaded\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(env_config, "BACKEND_ENV_FILE", env_file)
    monkeypatch.delenv("SCAMSHIELD_DISABLE_DOTENV", raising=False)
    monkeypatch.delenv("SCAMSHIELD_DOTENV_TEST_VALUE", raising=False)
    monkeypatch.chdir(tmp_path.parent)

    assert env_config.load_backend_env() is True
    assert os.environ["SCAMSHIELD_DOTENV_TEST_VALUE"] == "loaded"
