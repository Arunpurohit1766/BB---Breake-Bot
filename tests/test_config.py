"""Unit tests for application configuration and environment loading."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings


def test_default_settings_load_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings load cleanly with safe defaults when no LLM key is set."""
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("APP_NAME", raising=False)

    settings = Settings(_env_file=None)

    assert settings.app_name == "BB - Break Bot"
    assert settings.app_env == "development"
    assert settings.log_level == "INFO"
    assert settings.llm_provider == "groq"
    assert settings.resolved_llm_base_url == "https://api.groq.com/openai/v1"
    assert settings.has_llm_api_key is False
    assert settings.get_llm_api_key() is None


def test_settings_read_from_environment_and_mask_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Environment variables override defaults and SecretStr hides key in repr."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("APP_NAME", "BB Custom")
    monkeypatch.setenv("APP_ENV", "Production")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_API_KEY", "sk-test-super-secret-value")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("REQUEST_TIMEOUT_SECONDS", "15")
    monkeypatch.setenv("MAX_CONCURRENT_REQUESTS", "8")

    get_settings.cache_clear()
    settings = get_settings()
    try:
        assert settings.app_name == "BB Custom"
        assert settings.app_env == "production"
        assert settings.log_level == "DEBUG"
        assert settings.llm_provider == "openai"
        assert settings.resolved_llm_base_url == "https://api.openai.com/v1"
        assert settings.llm_model == "gpt-4o-mini"
        assert settings.request_timeout_seconds == 15.0
        assert settings.max_concurrent_requests == 8
        assert settings.has_llm_api_key is True
        assert settings.require_llm_api_key() == "sk-test-super-secret-value"
        assert "sk-test-super-secret-value" not in repr(settings)
    finally:
        get_settings.cache_clear()


def test_blank_api_key_treated_as_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whitespace or empty LLM_API_KEY behaves identically to unset."""
    monkeypatch.setenv("LLM_API_KEY", "   ")
    settings = Settings(_env_file=None)
    assert settings.has_llm_api_key is False
    with pytest.raises(ValueError, match="LLM_API_KEY"):
        settings.require_llm_api_key()


def test_invalid_configuration_rejected() -> None:
    """Invalid URLs, out-of-range limits, and missing custom base URLs fail validation."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, llm_base_url="ftp://invalid.example.com")

    with pytest.raises(ValidationError):
        Settings(_env_file=None, llm_provider="openai_compatible")

    with pytest.raises(ValidationError):
        Settings(_env_file=None, max_concurrent_requests=0)

    with pytest.raises(ValidationError):
        Settings(_env_file=None, request_timeout_seconds=-1.0)
