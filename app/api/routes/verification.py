"""Before/after patch re-verification and comparison report API endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from app.api.dependencies import AppContainer, get_container
from app.api.scan_manager import (
    PatchNotFoundError,
    ScanNotFoundError,
    ScanStateConflictError,
    VerificationNotFoundError,
)
from app.schemas.scan import (
    BeforeAfterComparisonReport,
    ReVerificationApiRequest,
    TargetMode,
    VerificationApiResponse,
)
from app.targets.factory import UnsupportedTargetError
from app.targets.ssrf import SSRFValidationError

router = APIRouter(tags=["verification"])


@router.post("/api/patches/{patch_id}/verify", response_model=VerificationApiResponse)
async def verify_patch(
    patch_id: UUID,
    request: Optional[ReVerificationApiRequest] = None,
    container: AppContainer = Depends(get_container),
) -> VerificationApiResponse:
    """Re-run baseline attacks across isolated original and patched configurations."""
    req = request or ReVerificationApiRequest()
    try:
        patch_report = container.scan_manager.get_patch(patch_id)
        source_scan = container.scan_manager.get_scan_report(patch_report.source_scan_id)
    except (PatchNotFoundError, ScanNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScanStateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    if (
        req.patched_target_config is not None
        and req.patched_target_config.mode == TargetMode.HTTP_ENDPOINT
        and req.patched_target_config.endpoint_url is not None
    ):
        try:
            container.ssrf_validator.validate_url(str(req.patched_target_config.endpoint_url))
        except SSRFValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"Patched target URL blocked by SSRF protection: {exc}",
            ) from exc

    try:
        comparison = await container.re_verifier.verify(
            original_scan=source_scan,
            patch_report=patch_report,
            request=req,
            patched_target_config=req.patched_target_config,
        )
    except (ValueError, UnsupportedTargetError, SSRFValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    container.scan_manager.store_verification(comparison)
    return VerificationApiResponse(
        verification_id=comparison.verification_id,
        original_scan_id=comparison.original_scan_id,
        patch_id=comparison.patch_id,
        status=comparison.status,
        status_reason=comparison.status_reason,
        total_attacks_compared=comparison.total_attacks_compared,
        resolved_vulnerabilities=comparison.resolved_finding_count,
        remaining_vulnerabilities=comparison.remaining_vulnerability_count,
        new_regressions=comparison.new_regression_count,
        inconclusive_results=comparison.inconclusive_count,
        execution_errors=comparison.execution_error_count,
        vulnerability_reduction_pct=comparison.vulnerability_reduction_pct,
        report=comparison,
    )


@router.get("/api/verifications/{verification_id}", response_model=BeforeAfterComparisonReport)
async def get_verification_report(
    verification_id: UUID,
    container: AppContainer = Depends(get_container),
) -> BeforeAfterComparisonReport:
    """Retrieve a stored before/after verification comparison report."""
    try:
        return container.scan_manager.get_verification(verification_id)
    except VerificationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
