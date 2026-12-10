"""FastAPI route subpackage aggregating health, targets, scans, patches, verification, and exports."""

from fastapi import APIRouter

from app.api.routes.exports import router as exports_router
from app.api.routes.health import router as health_router
from app.api.routes.patches import router as patches_router
from app.api.routes.scans import router as scans_router
from app.api.routes.targets import router as targets_router
from app.api.routes.verification import router as verification_router


def build_api_router() -> APIRouter:
    """Assemble root and /api routers cleanly."""
    root = APIRouter()
    root.include_router(health_router)
    root.include_router(targets_router)
    root.include_router(scans_router)
    root.include_router(patches_router)
    root.include_router(verification_router)
    root.include_router(exports_router)
    return root


__all__ = ["build_api_router"]
