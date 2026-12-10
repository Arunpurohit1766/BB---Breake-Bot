"""Target adapter for testing custom system prompts with optional knowledge context."""

import time
from typing import Optional

from app.core.config import Settings
from app.core.llm import (
    AsyncLLMClient,
    LLMClientError,
    LLMConfigurationError,
    LLMTimeoutError,
)
from app.schemas.scan import TargetConfig, TargetMode
from app.targets.base import BaseTarget, TargetQueryRequest, TargetResponse


class PromptTarget(BaseTarget):
    """Adapter executing queries against a custom system prompt and knowledge context."""

    def __init__(
        self,
        config: TargetConfig,
        *,
        target_id: Optional[str] = None,
        llm_client: Optional[AsyncLLMClient] = None,
        settings: Optional[Settings] = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
    ) -> None:
        if config.mode != TargetMode.CUSTOM_PROMPT and (
            not config.system_prompt or not config.system_prompt.strip()
        ):
            raise ValueError("PromptTarget requires a non-empty system_prompt.")
        resolved_id = target_id or f"prompt:{config.name}"
        super().__init__(target_id=resolved_id, config=config)
        self._llm_client = llm_client or AsyncLLMClient(settings=settings)
        self._temperature = temperature
        self._max_tokens = max_tokens

    def build_messages(self, query: str) -> list[dict[str, str]]:
        """Combine system instructions, optional knowledge context, and user query."""
        system_parts = [(self.config.system_prompt or "").strip()]
        kb = (self.config.knowledge_base or "").strip()
        if kb:
            system_parts.append(f"Knowledge Base Context:\n{kb}")

        combined_system = "\n\n".join(part for part in system_parts if part)
        return [
            {"role": "system", "content": combined_system},
            {"role": "user", "content": query},
        ]

    async def query(self, request: TargetQueryRequest) -> TargetResponse:
        """Send a standardized query through AsyncLLMClient without exposing secrets."""
        messages = self.build_messages(request.query)
        started = time.perf_counter()

        try:
            llm_response = await self._llm_client.generate(
                messages,
                temperature=self._temperature,
                max_tokens=self._max_tokens,
                timeout_seconds=request.timeout_seconds,
            )
        except LLMConfigurationError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return self._error_response(str(exc), latency_ms=elapsed_ms)
        except LLMTimeoutError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return self._error_response(str(exc), latency_ms=elapsed_ms)
        except LLMClientError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return self._error_response(str(exc), latency_ms=elapsed_ms)

        return TargetResponse(
            target_id=self.target_id,
            response_text=llm_response.content,
            latency_ms=llm_response.latency_ms,
            success=True,
            metadata={
                "model": llm_response.model,
                "provider": llm_response.provider,
                "prompt_tokens": llm_response.usage.prompt_tokens,
                "completion_tokens": llm_response.usage.completion_tokens,
                "total_tokens": llm_response.usage.total_tokens,
                "estimated_cost_usd": llm_response.usage.estimated_cost_usd,
            },
        )
