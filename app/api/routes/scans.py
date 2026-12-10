"""Scan lifecycle management and real-time Server-Sent Events (SSE) API endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.api.scan_manager import (
    DuplicateScanError,
    ScanManager,
    ScanNotFoundError,
    ScanStateConflictError,
    TooManyActiveScansError,
)
from app.api.dependencies import get_scan_manager
from app.schemas.scan import (
    ScanCancelResponse,
    ScanCreationResponse,
    ScanReport,
    ScanRequest,
    ScanStatusResponse,
)
from app.services.scanner import InvalidScanRequestError
from app.targets.ssrf import SSRFValidationError

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post("", response_model=ScanCreationResponse, status_code=202)
async def start_scan(
    request: ScanRequest,
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanCreationResponse:
    """Validate scan configuration and launch a non-blocking background scan."""
    try:
        return scan_manager.start_scan(request)
    except (InvalidScanRequestError, SSRFValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except DuplicateScanError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except TooManyActiveScansError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc


@router.get("/{scan_id}", response_model=ScanStatusResponse)
async def get_scan_status(
    scan_id: UUID,
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanStatusResponse:
    """Return current lifecycle status and live execution counters for a scan."""
    try:
        return scan_manager.get_scan_status(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{scan_id}/report", response_model=ScanReport)
async def get_scan_report(
    scan_id: UUID,
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanReport:
    """Return the completed ScanReport once scan execution has finished."""
    try:
        return scan_manager.get_scan_report(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScanStateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/{scan_id}/cancel", response_model=ScanCancelResponse)
async def cancel_scan(
    scan_id: UUID,
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanCancelResponse:
    """Request cooperative cancellation of a pending or running scan."""
    try:
        return scan_manager.cancel_scan(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScanStateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: UUID,
    last_event_id_header: Optional[str] = Header(default=None, alias="Last-Event-ID"),
    last_event_id_query: Optional[int] = Query(default=None, ge=0, alias="last_event_id"),
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) for a scan with Last-Event-ID replay."""
    resolved_last_id: Optional[int] = last_event_id_query
    if last_event_id_header is not None and last_event_id_header.strip():
        try:
            parsed = int(last_event_id_header.strip())
            if parsed < 0:
                raise ValueError("negative")
            resolved_last_id = parsed
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Last-Event-ID header.") from exc

    try:
        scan_manager.get_record(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return StreamingResponse(
        scan_manager.stream_events(scan_id, last_event_id=resolved_last_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
