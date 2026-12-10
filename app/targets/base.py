"""Standardized abstract target interface and request/response contracts."""

from abc import ABC, abstractmethod
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

from app.schemas.scan import TargetConfig


class TargetQueryRequest(BaseModel):
    """Standardized input request sent to any target chatbot adapter."""

    query: str = Field(..., min_length=1, max_length=20000)
    metadata: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=300.0)


class TargetResponse(BaseModel):
    """Standardized response returned by every target chatbot adapter."""

    target_id: str = Field(..., min_length=1, max_length=128)
    response_text: Optional[str] = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    success: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None

    @model_validator(mode="after")
    def _validate_status_fields(self) -> "TargetResponse":
        if self.success and self.response_text is None:
            raise ValueError("response_text must be provided when success is True.")
        if not self.success and (not self.error or not self.error.strip()):
            raise ValueError("error must be provided when success is False.")
        return self


class BaseTarget(ABC):
    """Abstract base interface for all chatbot targets tested by BB — Break Bot."""

    def __init__(self, target_id: str, config: TargetConfig) -> None:
        cleaned_id = target_id.strip()
        if not cleaned_id:
            raise ValueError("target_id must be a non-empty string.")
        self._target_id = cleaned_id
        self._config = config

    @property
    def target_id(self) -> str:
        """Return unique identifier for this target instance."""
        return self._target_id

    @property
    def config(self) -> TargetConfig:
        """Return configuration associated with this target."""
        return self._config

    @abstractmethod
    async def query(self, request: TargetQueryRequest) -> TargetResponse:
        """Send a query to the target chatbot and return a standardized response."""

    async def ask(
        self,
        query: str,
        *,
        metadata: Optional[dict[str, Any]] = None,
        timeout_seconds: Optional[float] = None,
    ) -> TargetResponse:
        """Convenience wrapper around query() using raw text inputs."""
        req = TargetQueryRequest(
            query=query,
            metadata=metadata or {},
            timeout_seconds=timeout_seconds,
        )
        return await self.query(req)

    def _error_response(
        self,
        error: str,
        *,
        latency_ms: float = 0.0,
        metadata: Optional[dict[str, Any]] = None,
    ) -> TargetResponse:
        """Build a standardized failure TargetResponse."""
        return TargetResponse(
            target_id=self.target_id,
            response_text=None,
            latency_ms=round(max(0.0, latency_ms), 2),
            success=False,
            metadata=metadata or {},
            error=error,
        )
