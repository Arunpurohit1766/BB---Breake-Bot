"""Health and readiness API endpoints without exposing secrets or environment state."""

from fastapi import APIRouter, Depends

from app.api.dependencies import AppContainer, get_container

router = APIRouter(tags=["health"])


def _health_payload(container: AppContainer) -> dict[str, object]:
    settings = container.settings
    return {
        "status": "ok",
        "app": settings.app_name,
        "environment": settings.app_env,
        "version": settings.app_version,
        "llm_configured": settings.has_llm_api_key,
        "readiness": {
            "active_scans": container.scan_manager.active_scan_count,
            "stored_scans": container.scan_manager.total_scan_count,
            "registered_target_modes": [
                m.value for m in container.target_factory.registered_modes()
            ],
        },
    }


@router.get("/health")
async def root_health(container: AppContainer = Depends(get_container)) -> dict[str, object]:
    """Compatibility root health probe."""
    return _health_payload(container)


@router.get("/api/health")
async def api_health(container: AppContainer = Depends(get_container)) -> dict[str, object]:
    """Versioned API health and readiness probe."""
    return _health_payload(container)
