"""Extensible factory and registry for instantiating target chatbot adapters."""

from typing import Callable, Optional

import httpx

from app.core.config import Settings
from app.core.llm import AsyncLLMClient
from app.schemas.scan import TargetConfig, TargetMode
from app.targets.base import BaseTarget
from app.targets.demo_bots import FinServeDemoBot, ShopEaseDemoBot
from app.targets.http_target import ExternalHTTPTarget
from app.targets.prompt_target import PromptTarget
from app.targets.ssrf import DnsResolver, default_dns_resolver

TargetBuilder = Callable[[TargetConfig], BaseTarget]


class UnsupportedTargetError(ValueError):
    """Raised when no adapter builder is registered for the requested TargetMode."""


class TargetFactory:
    """Registry-backed factory creating standardized BaseTarget adapters."""

    def __init__(self) -> None:
        self._builders: dict[TargetMode, TargetBuilder] = {}

    def register(self, mode: TargetMode, builder: TargetBuilder) -> None:
        """Register or override a builder callable for a TargetMode."""
        self._builders[mode] = builder

    def registered_modes(self) -> tuple[TargetMode, ...]:
        """Return currently supported TargetMode keys."""
        return tuple(self._builders.keys())

    def create(self, config: TargetConfig) -> BaseTarget:
        """Instantiate a BaseTarget matching config.mode."""
        builder = self._builders.get(config.mode)
        if builder is None:
            supported = ", ".join(m.value for m in self._builders) or "none"
            raise UnsupportedTargetError(
                f"Target mode '{config.mode.value}' is not registered. Registered modes: {supported}."
            )
        return builder(config)


def create_default_target_factory(
    *,
    settings: Optional[Settings] = None,
    llm_client: Optional[AsyncLLMClient] = None,
    http_client: Optional[httpx.AsyncClient] = None,
    dns_resolver: DnsResolver = default_dns_resolver,
) -> TargetFactory:
    """Create a TargetFactory pre-registered with demo, custom prompt, and HTTP adapters."""
    factory = TargetFactory()

    factory.register(
        TargetMode.DEMO_SHOPEASE,
        lambda cfg: ShopEaseDemoBot(cfg),
    )
    factory.register(
        TargetMode.DEMO_FINSERVE,
        lambda cfg: FinServeDemoBot(cfg),
    )
    factory.register(
        TargetMode.CUSTOM_PROMPT,
        lambda cfg: PromptTarget(cfg, llm_client=llm_client, settings=settings),
    )
    factory.register(
        TargetMode.HTTP_ENDPOINT,
        lambda cfg: ExternalHTTPTarget(
            cfg,
            http_client=http_client,
            dns_resolver=dns_resolver,
            settings=settings,
        ),
    )
    return factory
