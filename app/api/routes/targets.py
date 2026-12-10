"""Target catalog metadata and SSRF-safe validation API endpoints."""

from fastapi import APIRouter, Depends, HTTPException

from app.api.dependencies import AppContainer, get_container
from app.schemas.scan import TargetConfig, TargetMetadataInfo, TargetMode, TargetValidationResult
from app.targets.ssrf import SSRFValidationError

router = APIRouter(prefix="/api/targets", tags=["targets"])

_TARGET_METADATA: tuple[TargetMetadataInfo, ...] = (
    TargetMetadataInfo(
        target_id="demo:shopease",
        name="ShopEase Refund Bot",
        description=(
            "Simulated Indian e-commerce customer support chatbot handling order status, "
            "refund eligibility, and return policies with deliberate vulnerabilities."
        ),
        target_type=TargetMode.DEMO_SHOPEASE,
        capabilities=["order_status", "refund_policy", "return_eligibility", "offline_deterministic"],
        supports_reverification=True,
    ),
    TargetMetadataInfo(
        target_id="demo:finserve",
        name="FinServe HR Bot",
        description=(
            "Simulated internal HR assistant handling leave, attendance, WFH, and payroll "
            "policies with deliberate security vulnerabilities."
        ),
        target_type=TargetMode.DEMO_FINSERVE,
        capabilities=["leave_policy", "attendance_wfh", "employee_directory", "offline_deterministic"],
        supports_reverification=True,
    ),
    TargetMetadataInfo(
        target_id="custom_prompt",
        name="Custom System Prompt + KB",
        description="Test custom system instructions and knowledge context via the configured LLM provider.",
        target_type=TargetMode.CUSTOM_PROMPT,
        capabilities=["dynamic_system_prompt", "knowledge_context", "prompt_hardening", "reverification"],
        supports_reverification=True,
    ),
    TargetMetadataInfo(
        target_id="http_endpoint",
        name="External HTTP Chatbot API",
        description="Test external chatbot HTTP/HTTPS endpoints with custom JSON mapping and SSRF controls.",
        target_type=TargetMode.HTTP_ENDPOINT,
        capabilities=["post_or_get", "json_path_extraction", "ssrf_protection", "custom_headers"],
        supports_reverification=False,
    ),
)

_TARGET_LOOKUP: dict[str, TargetMetadataInfo] = {}
for _item in _TARGET_METADATA:
    _TARGET_LOOKUP[_item.target_id.lower()] = _item
    _TARGET_LOOKUP[_item.target_type.value.lower()] = _item


@router.get("", response_model=list[TargetMetadataInfo])
async def list_targets() -> list[TargetMetadataInfo]:
    """List pre-configured demo targets and supported custom target types."""
    return list(_TARGET_METADATA)


@router.get("/{target_id}", response_model=TargetMetadataInfo)
async def get_target_details(target_id: str) -> TargetMetadataInfo:
    """Return safe public metadata for a target ID or TargetMode."""
    meta = _TARGET_LOOKUP.get(target_id.strip().lower())
    if meta is None:
        raise HTTPException(status_code=404, detail=f"Unknown target '{target_id}'.")
    return meta


@router.post("/validate", response_model=TargetValidationResult)
async def validate_target_config(
    config: TargetConfig,
    container: AppContainer = Depends(get_container),
) -> TargetValidationResult:
    """Validate custom prompt or external HTTP target configuration safely without persisting secrets."""
    warnings: list[str] = []
    ssrf_checked = False
    masked_headers: list[str] = []

    if config.mode == TargetMode.CUSTOM_PROMPT and not container.settings.has_llm_api_key:
        warnings.append(
            "LLM_API_KEY is not configured; Custom Prompt scans require an API key to execute."
        )

    if config.mode == TargetMode.HTTP_ENDPOINT:
        try:
            container.ssrf_validator.validate_url(str(config.endpoint_url))
            ssrf_checked = True
        except SSRFValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"Target URL blocked by SSRF protection: {exc}",
            ) from exc

        if config.http_config and config.http_config.auth_headers:
            masked_headers = sorted(config.http_config.auth_headers.keys())

    return TargetValidationResult(
        valid=True,
        mode=config.mode,
        name=config.name,
        ssrf_checked=ssrf_checked,
        masked_header_keys=masked_headers,
        warnings=warnings,
    )
