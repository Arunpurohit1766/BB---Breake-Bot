"""Autonomous patch generation and patch artifact retrieval API endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from app.api.dependencies import AppContainer, get_container
from app.api.scan_manager import PatchNotFoundError, ScanNotFoundError, ScanStateConflictError
from app.schemas.scan import PatchApiResponse, PatchReport, PatchRequestOptions

router = APIRouter(tags=["patches"])


@router.post("/api/scans/{scan_id}/patch", response_model=PatchApiResponse, status_code=201)
async def generate_patch_for_scan(
    scan_id: UUID,
    options: Optional[PatchRequestOptions] = None,
    container: AppContainer = Depends(get_container),
) -> PatchApiResponse:
    """Analyze confirmed scan findings and generate a proposed non-destructive patch."""
    req_options = options or PatchRequestOptions()
    try:
        scan_report = container.scan_manager.get_scan_report(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ScanStateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    analysis = container.vulnerability_analyzer.analyze(scan_report)
    patch_report = await container.auto_patcher.generate_patch(
        scan_report,
        analysis=analysis,
        use_llm=req_options.use_llm,
    )
    container.scan_manager.store_patch(patch_report)

    summary = (
        f"Reviewed {analysis.total_results_reviewed} result(s): "
        f"{analysis.confirmed_vulnerable_count} confirmed vulnerability/vulnerabilities across "
        f"{len(analysis.themes)} theme(s)."
    )
    return PatchApiResponse(
        patch_id=patch_report.patch_id,
        source_scan_id=patch_report.source_scan_id,
        status=patch_report.status,
        remediation_summary=summary,
        proposed_hardened_prompt=patch_report.proposed_hardened_prompt,
        guardrail_config={
            "recommended_input_policy": patch_report.recommended_input_policy.model_dump(mode="json"),
            "recommended_output_policy": patch_report.recommended_output_policy.model_dump(mode="json"),
            "guardrail_rules_added": list(patch_report.guardrail_rules_added),
        },
        patch_report=patch_report,
    )


@router.get("/api/patches/{patch_id}", response_model=PatchReport)
async def get_patch_report(
    patch_id: UUID,
    container: AppContainer = Depends(get_container),
) -> PatchReport:
    """Retrieve a generated PatchReport by its identifier."""
    try:
        return container.scan_manager.get_patch(patch_id)
    except PatchNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
