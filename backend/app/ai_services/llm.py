"""LLM provider abstraction and GroqCloud SDK integration."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

import httpx
from groq import APIConnectionError, APIStatusError, APITimeoutError, Groq
from groq import RateLimitError as GroqRateLimitError

from app.core.env import load_backend_env

load_backend_env()

DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_TIMEOUT_SECONDS = 20.0
MAX_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_RETRIES = 2
_SAFE_PROVIDER_CODE = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")


class LLMError(RuntimeError):
    """Raised when an LLM request fails or returns an unusable response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        provider_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.provider_code = provider_code


class LLMRateLimitError(LLMError):
    """Raised when GroqCloud rate-limits a generation request."""

    def __init__(
        self,
        retry_after: int | None = None,
        *,
        provider_code: str | None = None,
    ) -> None:
        super().__init__(
            "Groq rate limit or usage quota reached",
            status_code=429,
            provider_code=provider_code,
        )
        self.retry_after = retry_after


def _safe_status_message(status_code: int) -> str:
    """Map HTTP statuses to fixed diagnostics without logging provider text."""
    messages = {
        400: "Groq rejected the request; check the model and response format",
        401: "Groq authentication failed; check GROQ_API_KEY",
        402: "Groq account quota or billing limit reached",
        403: "Groq denied access to the requested model",
        404: "Groq model or endpoint was not found",
        408: "Groq request timed out",
    }
    return messages.get(
        status_code,
        f"Groq returned HTTP {status_code}",
    )


def _safe_provider_code(body: object) -> str | None:
    """Extract only a short machine-readable provider code."""
    if not isinstance(body, Mapping):
        return None
    error = body.get("error")
    if not isinstance(error, Mapping):
        return None
    code = error.get("code") or error.get("type")
    if isinstance(code, str) and _SAFE_PROVIDER_CODE.fullmatch(code):
        return code
    return None


def _retry_after_seconds(response: httpx.Response) -> int | None:
    value = response.headers.get("Retry-After", "").strip()
    if value.isdigit() and int(value) <= 3600:
        return int(value)
    return None


class LLMProvider(Protocol):
    """Minimal provider interface used by the explanation endpoint."""

    def generate(self, *, system_prompt: str, user_prompt: str) -> str:
        """Return the model's raw response text for the two prompts."""
        ...


def ai_explanations_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    """AI explanations require explicit opt-in and a backend API key."""
    env = os.environ if environ is None else environ
    raw = (env.get("AI_EXPLAIN_ENABLED") or "").strip().lower()
    return (
        raw in ("1", "true", "yes", "on")
        and bool((env.get("GROQ_API_KEY") or "").strip())
    )


@dataclass(frozen=True)
class GroqConfig:
    """Settings for the backend-only GroqCloud SDK provider."""

    api_key: str = field(repr=False)
    model: str = DEFAULT_GROQ_MODEL
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, str) or not self.api_key.strip():
            raise ValueError("GROQ_API_KEY must be a non-empty string")
        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("GROQ_MODEL must be a non-empty string")
        timeout = self.timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("GROQ_TIMEOUT_SECONDS must be a number")
        timeout = float(timeout)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("GROQ_TIMEOUT_SECONDS must be greater than 0")
        if timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"GROQ_TIMEOUT_SECONDS must be at most {MAX_TIMEOUT_SECONDS:g}"
            )

        object.__setattr__(self, "api_key", self.api_key.strip())
        object.__setattr__(self, "model", self.model.strip())
        object.__setattr__(self, "timeout_seconds", timeout)

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None
    ) -> "GroqConfig":
        env = os.environ if environ is None else environ
        api_key = (env.get("GROQ_API_KEY") or "").strip()
        if not api_key:
            raise ValueError("GROQ_API_KEY is not configured")
        model = (env.get("GROQ_MODEL") or "").strip() or DEFAULT_GROQ_MODEL
        raw_timeout = (env.get("GROQ_TIMEOUT_SECONDS") or "").strip()
        if raw_timeout:
            try:
                timeout = float(raw_timeout)
            except ValueError as exc:
                raise ValueError("GROQ_TIMEOUT_SECONDS must be a number") from exc
        else:
            timeout = DEFAULT_TIMEOUT_SECONDS
        return cls(api_key=api_key, model=model, timeout_seconds=timeout)


class GroqProvider:
    """Backend-only Groq adapter with no tools or response persistence."""

    def __init__(
        self,
        config: GroqConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if not isinstance(config, GroqConfig):
            raise TypeError("config must be a GroqConfig")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int):
            raise ValueError("max_retries must be a non-negative integer")
        if max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        self._config = config
        self._transport = transport
        self._max_retries = max_retries

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> "GroqProvider":
        return cls(GroqConfig.from_env(environ), transport=transport)

    @property
    def config(self) -> GroqConfig:
        return self._config

    @property
    def timeout_seconds(self) -> float:
        return self._config.timeout_seconds

    def generate(self, *, system_prompt: str, user_prompt: str) -> str:
        if not isinstance(system_prompt, str) or not system_prompt.strip():
            raise LLMError("System prompt must be a non-empty string")
        if not isinstance(user_prompt, str) or not user_prompt.strip():
            raise LLMError("User prompt must be a non-empty string")

        client_kwargs: dict[str, object] = {
            "api_key": self._config.api_key,
            "timeout": self._config.timeout_seconds,
            "max_retries": self._max_retries,
        }
        if self._transport is not None:
            client_kwargs["http_client"] = httpx.Client(
                transport=self._transport
            )

        try:
            with Groq(**client_kwargs) as client:
                completion = client.chat.completions.create(
                    model=self._config.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    max_completion_tokens=1200,
                    response_format={"type": "json_object"},
                )
        except GroqRateLimitError as exc:
            raise LLMRateLimitError(
                _retry_after_seconds(exc.response),
                provider_code=_safe_provider_code(exc.body),
            ) from None
        except APITimeoutError:
            raise LLMError("LLM request timed out") from None
        except APIConnectionError:
            raise LLMError("LLM request failed") from None
        except APIStatusError as exc:
            raise LLMError(
                _safe_status_message(int(exc.status_code)),
                status_code=int(exc.status_code),
                provider_code=_safe_provider_code(exc.body),
            ) from None

        if not completion.choices:
            raise LLMError("LLM returned an empty response")
        content = completion.choices[0].message.content
        if not isinstance(content, str) or not content.strip():
            raise LLMError("LLM returned an empty response")
        return content.strip()
