"""Shared FastAPI dependency container holding wired backend services."""

from dataclasses import dataclass
from typing import Optional

import httpx
from fastapi import Request

from app.api.scan_manager import ScanManager
from app.core.config import Settings, get_settings
from app.core.llm import AsyncLLMClient
from app.services.exporter import PytestExporter
from app.services.judge import DeterministicJudge, HybridJudge, LLMJudge
from app.services.patcher import AutoPatcher, ReVerifier, VulnerabilityAnalyzer
from app.services.scanner import ScannerService
from app.targets import TargetFactory, create_default_target_factory
from app.targets.ssrf import DnsResolver, SSRFValidator, default_dns_resolver


@dataclass
class AppContainer:
    """Per-application container keeping service singletons isolated per FastAPI instance."""

    settings: Settings
    ssrf_validator: SSRFValidator
    target_factory: TargetFactory
    scanner_service: ScannerService
    vulnerability_analyzer: VulnerabilityAnalyzer
    auto_patcher: AutoPatcher
    re_verifier: ReVerifier
    pytest_exporter: PytestExporter
    scan_manager: ScanManager


def build_app_container(
    *,
    settings: Optional[Settings] = None,
    scanner_service: Optional[ScannerService] = None,
    auto_patcher: Optional[AutoPatcher] = None,
    re_verifier: Optional[ReVerifier] = None,
    pytest_exporter: Optional[PytestExporter] = None,
    target_factory: Optional[TargetFactory] = None,
    http_client: Optional[httpx.AsyncClient] = None,
    dns_resolver: Optional[DnsResolver] = None,
    max_active_scans: int = 10,
    sse_heartbeat_seconds: float = 15.0,
    sse_queue_maxsize: int = 100,
    sse_history_size: int = 250,
) -> AppContainer:
    """Assemble isolated service graph cleanly for create_app() and tests."""
    app_settings = settings or get_settings()
    resolver = dns_resolver or default_dns_resolver
    ssrf_validator = SSRFValidator(dns_resolver=resolver)

    llm_client = AsyncLLMClient(settings=app_settings, http_client=http_client)
    resolved_factory = target_factory or create_default_target_factory(
        settings=app_settings,
        llm_client=llm_client,
        http_client=http_client,
        dns_resolver=resolver,
    )

    hybrid_judge = HybridJudge(
        deterministic_judge=DeterministicJudge(),
        llm_judge=LLMJudge(llm_client=llm_client, settings=app_settings),
    )

    resolved_scanner = scanner_service or ScannerService(
        target_factory=resolved_factory,
        hybrid_judge=hybrid_judge,
        settings=app_settings,
    )
    analyzer = VulnerabilityAnalyzer()
    resolved_patcher = auto_patcher or AutoPatcher(
        analyzer=analyzer,
        llm_client=llm_client,
        settings=app_settings,
    )
    resolved_verifier = re_verifier or ReVerifier(
        target_factory=resolved_factory,
        hybrid_judge=hybrid_judge,
        settings=app_settings,
    )
    resolved_exporter = pytest_exporter or PytestExporter()
    manager = ScanManager(
        scanner=resolved_scanner,
        ssrf_validator=ssrf_validator,
        max_active_scans=max_active_scans,
        sse_heartbeat_seconds=sse_heartbeat_seconds,
        sse_queue_maxsize=sse_queue_maxsize,
        sse_history_size=sse_history_size,
    )

    return AppContainer(
        settings=app_settings,
        ssrf_validator=ssrf_validator,
        target_factory=resolved_factory,
        scanner_service=resolved_scanner,
        vulnerability_analyzer=analyzer,
        auto_patcher=resolved_patcher,
        re_verifier=resolved_verifier,
        pytest_exporter=resolved_exporter,
        scan_manager=manager,
    )


def get_container(request: Request) -> AppContainer:
    """FastAPI dependency returning the app's service container."""
    return request.app.state.container


def get_scan_manager(request: Request) -> ScanManager:
    """FastAPI dependency returning the active ScanManager."""
    return get_container(request).scan_manager
