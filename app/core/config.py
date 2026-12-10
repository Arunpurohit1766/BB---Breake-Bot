"""Application configuration loaded from environment variables and .env files."""

from functools import lru_cache
import logging
from typing import Literal, Optional

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROVIDER_BASE_URLS: dict[str, str] = {
    "groq": "https://api.groq.com/openai/v1",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}


class Settings(BaseSettings):
    """Centralized validated configuration for BB — Break Bot."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="BB - Break Bot", min_length=1, max_length=120)
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_version: str = Field(default="0.1.0", min_length=1, max_length=32)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    llm_provider: Literal["groq", "openai", "openrouter", "openai_compatible"] = "groq"
    llm_api_key: Optional[SecretStr] = None
    llm_model: str = Field(default="llama-3.3-70b-versatile", min_length=1, max_length=120)
    llm_base_url: Optional[str] = None

    request_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    max_concurrent_requests: int = Field(default=5, ge=1, le=50)

    @field_validator("app_env", mode="before")
    @classmethod
    def _normalize_app_env(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("llm_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("llm_api_key", mode="before")
    @classmethod
    def _normalize_api_key(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        if isinstance(value, SecretStr) and not value.get_secret_value().strip():
            return None
        return value

    @field_validator("llm_base_url", mode="before")
    @classmethod
    def _validate_base_url(cls, value: object) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("LLM_BASE_URL must be a string.")
        cleaned = value.strip().rstrip("/")
        if not cleaned:
            return None
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise ValueError("LLM_BASE_URL must start with 'http://' or 'https://'.")
        return cleaned

    @model_validator(mode="after")
    def _validate_provider_requirements(self) -> "Settings":
        if self.llm_provider == "openai_compatible" and not self.llm_base_url:
            raise ValueError("LLM_BASE_URL is required when LLM_PROVIDER is 'openai_compatible'.")
        return self

    @property
    def has_llm_api_key(self) -> bool:
        """Return True only when a non-empty LLM API key is configured."""
        return self.llm_api_key is not None and bool(self.llm_api_key.get_secret_value().strip())

    @property
    def resolved_llm_base_url(self) -> str:
        """Return the explicit base URL or default URL for the selected provider."""
        if self.llm_base_url:
            return self.llm_base_url
        return PROVIDER_BASE_URLS[self.llm_provider]

    def get_llm_api_key(self) -> Optional[str]:
        """Return the plaintext API key if configured, without exposing it in repr."""
        if not self.has_llm_api_key or self.llm_api_key is None:
            return None
        return self.llm_api_key.get_secret_value().strip()

    def require_llm_api_key(self) -> str:
        """Return the configured API key or raise a ValueError if missing."""
        key = self.get_llm_api_key()
        if not key:
            raise ValueError("LLM_API_KEY is not configured.")
        return key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings loaded from environment and .env."""
    return Settings()


def configure_logging(level: str = "INFO") -> None:
    """Configure application logging with the requested log level."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=numeric_level,
            format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        )
    else:
        root_logger.setLevel(numeric_level)
