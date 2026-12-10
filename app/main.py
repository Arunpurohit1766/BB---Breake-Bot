"""FastAPI application entrypoint for BB — Break Bot."""

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import Any, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.dependencies import build_app_container
from app.api.routes import build_api_router
from app.core.config import Settings, configure_logging, get_settings
from app.services.exporter import PytestExporter
from app.services.patcher import AutoPatcher, ReVerifier
from app.services.scanner import ScannerService
from app.targets import TargetFactory
from app.targets.ssrf import DnsResolver

logger = logging.getLogger(__name__)


def _sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Strip potentially sensitive raw input payloads from Pydantic validation details."""
    safe_items: list[dict[str, Any]] = []
    for err in errors:
        if not isinstance(err, dict):
            continue
        item = {
            "type": err.get("type"),
            "loc": err.get("loc"),
            "msg": err.get("msg"),
        }
        safe_items.append(item)
    return safe_items


def create_app(
    settings: Optional[Settings] = None,
    *,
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
) -> FastAPI:
    """Create and configure the FastAPI application instance with lifecycle management."""
    app_settings = settings or get_settings()
    configure_logging(app_settings.log_level)

    container = build_app_container(
        settings=app_settings,
        scanner_service=scanner_service,
        auto_patcher=auto_patcher,
        re_verifier=re_verifier,
        pytest_exporter=pytest_exporter,
        target_factory=target_factory,
        http_client=http_client,
        dns_resolver=dns_resolver,
        max_active_scans=max_active_scans,
        sse_heartbeat_seconds=sse_heartbeat_seconds,
        sse_queue_maxsize=sse_queue_maxsize,
        sse_history_size=sse_history_size,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        yield
        await app_instance.state.container.scan_manager.shutdown()

    application = FastAPI(
        title=app_settings.app_name,
        version=app_settings.app_version,
        description="Autonomous AI Security & Regression Testing Lab",
        lifespan=lifespan,
    )
    application.state.container = container

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
            )
        return response

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error_code": "validation_error",
                "detail": _sanitize_validation_errors(list(exc.errors())),
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled API exception on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={
                "error_code": "internal_server_error",
                "detail": "An unexpected internal error occurred.",
            },
        )

    application.include_router(build_api_router())

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.is_dir():
        application.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @application.get("/", include_in_schema=False)
    async def serve_dashboard() -> FileResponse:
        """Serve the BB Security Lab single-page frontend shell."""
        index_file = static_dir / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=404, detail="Frontend bundle not found.")
        return FileResponse(index_file, media_type="text/html; charset=utf-8")

    return application


app = create_app()
