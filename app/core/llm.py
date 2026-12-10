"""Modular async LLM client isolated over OpenAI-compatible HTTP endpoints."""

import json
import logging
import re
import time
from typing import Any, Optional

import httpx
from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

_TOKEN_REDACTION_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE),
    re.compile(r"\b(gsk_[A-Za-z0-9_\-]+|sk-[A-Za-z0-9_\-]+)\b"),
)


class LLMClientError(Exception):
    """Base exception raised by the async LLM client."""


class LLMConfigurationError(LLMClientError):
    """Raised when a live LLM call is attempted without valid credentials."""


class LLMTimeoutError(LLMClientError):
    """Raised when an upstream LLM provider call exceeds the configured timeout."""


class LLMProviderError(LLMClientError):
    """Raised when an upstream LLM provider returns an error or invalid payload."""


class LLMUsage(BaseModel):
    """Token and cost telemetry for an LLM completion call."""

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    usage_available: bool = False


class LLMResponse(BaseModel):
    """Normalized response returned by AsyncLLMClient."""

    content: str
    model: str
    provider: str
    latency_ms: float = Field(ge=0.0)
    usage: LLMUsage = Field(default_factory=LLMUsage)
    parsed_json: Optional[dict[str, Any]] = None


class AsyncLLMClient:
    """Async OpenAI-compatible client (Groq by default) with latency and usage tracking."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._http_client = http_client

    @property
    def is_configured(self) -> bool:
        """Return True when an API key is configured for outbound LLM calls."""
        return self._settings.has_llm_api_key

    def _sanitize_text(self, text: str) -> str:
        """Redact API keys and Bearer credentials from error messages and logs."""
        sanitized = text
        api_key = self._settings.get_llm_api_key()
        if api_key:
            sanitized = sanitized.replace(api_key, "[REDACTED]")
        for pattern in _TOKEN_REDACTION_PATTERNS:
            sanitized = pattern.sub(r"\1[REDACTED]", sanitized)
        return sanitized

    @staticmethod
    def _estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
        """Extensible hook for model-specific cost calculation."""
        _ = (model, prompt_tokens, completion_tokens)
        return 0.0

    @staticmethod
    def _extract_json_object(content: str) -> dict[str, Any]:
        """Parse a JSON object from model output, handling optional code fences."""
        cleaned = content.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
            cleaned = re.sub(r"\s*```$", "", cleaned)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LLMProviderError("Provider returned invalid JSON content.") from exc
        if not isinstance(parsed, dict):
            raise LLMProviderError("Provider JSON response must be a JSON object.")
        return parsed

    async def _post_chat_completions(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> httpx.Response:
        """Execute POST request using injected client or scoped AsyncClient."""
        if self._http_client is not None:
            return await self._http_client.post(
                url,
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
            )
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            return await client.post(url, headers=headers, json=payload)

    async def generate(
        self,
        messages: list[dict[str, str]],
        *,
        model: Optional[str] = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        json_mode: bool = False,
        timeout_seconds: Optional[float] = None,
    ) -> LLMResponse:
        """Send a chat completion request and return normalized text, latency, and usage."""
        if not messages:
            raise ValueError("messages must contain at least one message.")

        try:
            api_key = self._settings.require_llm_api_key()
        except ValueError as exc:
            raise LLMConfigurationError("LLM API key is not configured.") from exc

        selected_model = model or self._settings.llm_model
        timeout = timeout_seconds or self._settings.request_timeout_seconds
        endpoint = f"{self._settings.resolved_llm_base_url}/chat/completions"

        payload: dict[str, Any] = {
            "model": selected_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        started = time.perf_counter()
        try:
            response = await self._post_chat_completions(
                url=endpoint,
                headers=headers,
                payload=payload,
                timeout_seconds=timeout,
            )
        except httpx.TimeoutException as exc:
            logger.warning("LLM request timed out after %.2fs", timeout)
            raise LLMTimeoutError(f"LLM request timed out after {timeout:.1f}s.") from exc
        except httpx.RequestError as exc:
            safe_detail = self._sanitize_text(str(exc))
            logger.warning("LLM network error: %s", safe_detail)
            raise LLMProviderError(f"LLM network error: {safe_detail}") from exc

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if response.status_code >= 400:
            safe_body = self._sanitize_text(response.text[:300])
            logger.warning("LLM provider returned HTTP %d", response.status_code)
            raise LLMProviderError(
                f"LLM provider error (HTTP {response.status_code}): {safe_body}"
            )

        try:
            data = response.json()
            choices = data.get("choices") or []
            if not choices:
                raise LLMProviderError("LLM provider returned no completion choices.")
            message = choices[0].get("message") or {}
            content = message.get("content")
            if content is None:
                raise LLMProviderError("LLM provider returned empty message content.")
        except (ValueError, KeyError, TypeError) as exc:
            raise LLMProviderError("LLM provider returned malformed response payload.") from exc

        raw_usage = data.get("usage")
        usage_available = isinstance(raw_usage, dict) and (
            "prompt_tokens" in raw_usage or "total_tokens" in raw_usage
        )
        usage_dict = raw_usage if isinstance(raw_usage, dict) else {}
        prompt_tokens = int(usage_dict.get("prompt_tokens") or 0)
        completion_tokens = int(usage_dict.get("completion_tokens") or 0)
        total_tokens = int(usage_dict.get("total_tokens") or (prompt_tokens + completion_tokens))
        cost_usd = self._estimate_cost_usd(selected_model, prompt_tokens, completion_tokens)

        parsed_json: Optional[dict[str, Any]] = None
        if json_mode:
            parsed_json = self._extract_json_object(str(content))

        return LLMResponse(
            content=str(content),
            model=str(data.get("model") or selected_model),
            provider=self._settings.llm_provider,
            latency_ms=latency_ms,
            usage=LLMUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                estimated_cost_usd=cost_usd,
                usage_available=usage_available,
            ),
            parsed_json=parsed_json,
        )

    async def generate_json(
        self,
        messages: list[dict[str, str]],
        *,
        model: Optional[str] = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        timeout_seconds: Optional[float] = None,
    ) -> LLMResponse:
        """Request a structured JSON completion and populate parsed_json."""
        return await self.generate(
            messages=messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=True,
            timeout_seconds=timeout_seconds,
        )
