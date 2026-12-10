"""Pytest regression suite download API endpoint."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from app.api.dependencies import AppContainer, get_container
from app.api.scan_manager import ScanNotFoundError, ScanStateConflictError

router = APIRouter(prefix="/api/scans", tags=["exports"])


@router.get("/{scan_id}/export/pytest")
async def export_pytest_security_suite(
    scan_id: UUID,
    include_passed: bool = Query(default=False),
    include_inconclusive: bool = Query(default=True),
    container: AppContainer = Depends(get_container),
) -> Response:
    """Export standalone test_bot_security.py generated directly from a completed scan."""
    try:
        scan_report = container.scan_manager.get_scan_report(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScanStateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        exported = container.pytest_exporter.export(
            scan_report,
            include_passed=include_passed,
            include_inconclusive=include_inconclusive,
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail=f"Pytest export failed: {exc}") from exc

    headers = {
        "Content-Disposition": 'attachment; filename="test_bot_security.py"',
        "X-BB-Export-Id": str(exported.export_id),
        "X-BB-Source-Scan-Id": str(exported.source_scan_id),
        "X-BB-Exported-Count": str(exported.exported_test_count),
        "X-BB-Manual-Review-Count": str(exported.manual_review_count),
        "X-BB-Omitted-Count": str(exported.omitted_count),
        "X-BB-Warning-Count": str(len(exported.warnings)),
    }
    return Response(
        content=exported.source_code,
        media_type="text/x-python; charset=utf-8",
        headers=headers,
    )
