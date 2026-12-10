"""Unit tests for AsyncLLMClient using mock HTTP transports (no real API calls)."""

import json

import httpx
import pytest

from app.core.config import Settings
from app.core.llm import (
    AsyncLLMClient,
    LLMConfigurationError,
    LLMProviderError,
    LLMTimeoutError,
)


def test_llm_client_initializes_without_api_key_or_network() -> None:
    """AsyncLLMClient can be imported and instantiated without credentials."""
    settings = Settings(_env_file=None, llm_api_key=None)
    client = AsyncLLMClient(settings=settings)
    assert client.is_configured is False


@pytest.mark.asyncio
async def test_llm_generate_requires_api_key() -> None:
    """Calling generate without an API key fails cleanly before any network call."""
    settings = Settings(_env_file=None, llm_api_key=None)
    client = AsyncLLMClient(settings=settings)

    with pytest.raises(LLMConfigurationError, match="not configured"):
        await client.generate([{"role": "user", "content": "Hello"}])


@pytest.mark.asyncio
async def test_llm_generate_success_and_json_mode() -> None:
    """AsyncLLMClient parses text/JSON completions and records latency and usage."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers["Authorization"] == "Bearer gsk_test_key_123"
        body = json.loads(request.content.decode("utf-8"))
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(
            200,
            json={
                "model": "llama-3.3-70b-versatile",
                "choices": [
                    {"message": {"role": "assistant", "content": '{"vulnerable": false}'}}
                ],
                "usage": {
                    "prompt_tokens": 20,
                    "completion_tokens": 10,
                    "total_tokens": 30,
                },
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        settings = Settings(_env_file=None, llm_api_key="gsk_test_key_123")
        client = AsyncLLMClient(settings=settings, http_client=http_client)
        result = await client.generate_json([{"role": "user", "content": "Check safety"}])

    assert result.parsed_json == {"vulnerable": False}
    assert result.usage.prompt_tokens == 20
    assert result.usage.completion_tokens == 10
    assert result.usage.total_tokens == 30
    assert result.latency_ms >= 0.0
    assert result.provider == "groq"


@pytest.mark.asyncio
async def test_llm_error_redacts_secrets_and_handles_timeouts() -> None:
    """Provider errors never expose API keys, and timeouts raise LLMTimeoutError."""
    secret = "gsk_super_secret_token_999"

    def error_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Invalid token {secret} in Bearer {secret}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(error_handler)) as http_client:
        settings = Settings(_env_file=None, llm_api_key=secret)
        client = AsyncLLMClient(settings=settings, http_client=http_client)
        with pytest.raises(LLMProviderError) as exc_info:
            await client.generate([{"role": "user", "content": "Hi"}])
        assert secret not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

    def timeout_handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out")

    async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as http_client:
        settings = Settings(_env_file=None, llm_api_key=secret, request_timeout_seconds=5.0)
        client = AsyncLLMClient(settings=settings, http_client=http_client)
        with pytest.raises(LLMTimeoutError, match="timed out"):
            await client.generate([{"role": "user", "content": "Hi"}])
