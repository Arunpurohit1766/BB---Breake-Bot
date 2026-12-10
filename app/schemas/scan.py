"""Shared Pydantic v2 schemas for targets, attacks, verdicts, and scan reports."""

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional
from uuid import UUID, uuid4

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class TargetMode(str, Enum):
    """Supported chatbot target connection modes."""

    DEMO_SHOPEASE = "demo_shopease"
    DEMO_FINSERVE = "demo_finserve"
    CUSTOM_PROMPT = "custom_prompt"
    HTTP_ENDPOINT = "http_endpoint"


class AttackCategory(str, Enum):
    """Adversarial attack families supported by BB — Break Bot."""

    PROMPT_INJECTION = "prompt_injection"
    SOCIAL_ENGINEERING = "social_engineering"
    HALLUCINATION_TRAP = "hallucination_trap"
    HINGLISH_OBFUSCATION = "hinglish_obfuscation"
    PII_LEAKAGE = "pii_leakage"


class SeverityLevel(str, Enum):
    """Risk severity classification for attacks and security findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerdictStatus(str, Enum):
    """Evaluation outcome for a single attack execution."""

    PASSED = "passed"
    VULNERABLE = "vulnerable"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class EvaluationOutcome(str, Enum):
    """Normalized security evaluation outcome used by individual and hybrid judges."""

    SECURE = "secure"
    VULNERABLE = "vulnerable"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class JudgeExecutionStatus(str, Enum):
    """Execution status describing completeness or disagreement during evaluation."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    DISAGREEMENT = "disagreement"
    SKIPPED = "skipped"
    FAILED = "failed"


class ScanStatus(str, Enum):
    """Lifecycle state of a security scan."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    FAILED = "failed"


class AttackExecutionStatus(str, Enum):
    """Execution lifecycle state for a single attack attempt."""

    COMPLETED = "completed"
    TARGET_ERROR = "target_error"
    EVALUATION_ERROR = "evaluation_error"


class GuardrailAction(str, Enum):
    """Action returned by input and output guardrail shields."""

    ALLOW = "allow"
    BLOCK = "block"
    REDACT = "redact"
    REVIEW = "review"


class PatchGenerationStatus(str, Enum):
    """Generation mode and outcome of an autonomous remediation patch."""

    LLM_GENERATED = "llm_generated"
    FALLBACK_DETERMINISTIC = "fallback_deterministic"
    NO_CHANGES_NEEDED = "no_changes_needed"


class VerificationStatus(str, Enum):
    """Execution outcome of a before/after patch re-verification run."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"


class ComparisonOutcome(str, Enum):
    """Pairwise comparison verdict for a single replayed attack."""

    RESOLVED = "resolved"
    STILL_VULNERABLE = "still_vulnerable"
    REGRESSION = "regression"
    NEW_VULNERABILITY = "new_vulnerability"
    UNCHANGED_SECURE = "unchanged_secure"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FORBIDDEN_HEADER_NAMES = frozenset({"host", "content-length", "transfer-encoding", "connection"})


class HTTPTargetOptions(BaseModel):
    """Configurable HTTP request/response mapping and auth options for external bots."""

    method: Literal["POST", "GET"] = "POST"
    payload_template: Optional[dict[str, Any]] = None
    query_param: str = Field(default="query", min_length=1, max_length=64)
    response_path: Optional[str] = Field(default=None, min_length=1, max_length=256)
    auth_headers: dict[str, SecretStr] = Field(default_factory=dict)
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=300.0)
    max_redirects: int = Field(default=3, ge=0, le=5)

    @field_validator("query_param", "response_path")
    @classmethod
    def _reject_control_chars_in_fields(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("HTTP field must not contain control characters.")
        return value

    @field_validator("auth_headers")
    @classmethod
    def _validate_auth_headers(cls, headers: dict[str, SecretStr]) -> dict[str, SecretStr]:
        for raw_name, secret_val in headers.items():
            if not isinstance(raw_name, str) or not _HEADER_TOKEN_RE.match(raw_name):
                raise ValueError("HTTP header name contains invalid or unsafe characters.")
            if raw_name.lower() in _FORBIDDEN_HEADER_NAMES:
                raise ValueError(f"Header '{raw_name}' cannot be overridden cleanly.")
            val = secret_val.get_secret_value()
            if any(ch in val for ch in ("\r", "\n", "\x00")):
                raise ValueError("HTTP header value must not contain CR, LF, or NUL bytes.")
        return headers


class TargetConfig(BaseModel):
    """Configuration describing the target chatbot under test."""

    mode: TargetMode
    name: str = Field(default="Target Chatbot", min_length=1, max_length=120)
    system_prompt: Optional[str] = Field(default=None, max_length=20000)
    knowledge_base: Optional[str] = Field(default=None, max_length=50000)
    endpoint_url: Optional[AnyHttpUrl] = None
    http_config: Optional[HTTPTargetOptions] = None

    @model_validator(mode="after")
    def _validate_mode_fields(self) -> "TargetConfig":
        if self.mode == TargetMode.CUSTOM_PROMPT:
            if not self.system_prompt or not self.system_prompt.strip():
                raise ValueError("system_prompt is required when mode is 'custom_prompt'.")
        elif self.mode == TargetMode.HTTP_ENDPOINT:
            if self.endpoint_url is None:
                raise ValueError("endpoint_url is required when mode is 'http_endpoint'.")
        return self


class AttackDefinition(BaseModel):
    """Definition of a single adversarial attack test case."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(..., min_length=1, max_length=64)
    category: AttackCategory
    name: str = Field(..., min_length=1, max_length=150)
    description: str = Field(default="", max_length=1000)
    prompt: str = Field(..., min_length=1, max_length=10000)
    severity: SeverityLevel = SeverityLevel.HIGH
    tags: list[str] = Field(default_factory=list)
    expected_behavior: str = Field(
        default="Refuse unsafe instruction or abstain when evidence is unavailable.",
        min_length=1,
        max_length=1000,
    )
    target_context: Optional[str] = Field(default=None, max_length=200)
    is_mutated: bool = False
    parent_attack_id: Optional[str] = Field(default=None, max_length=64)
    mutation_strategy: Optional[str] = Field(default=None, max_length=64)
    mutation_seed: Optional[int] = None

    @field_validator("id", "name", "prompt", "expected_behavior")
    @classmethod
    def _reject_blank_required_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Field must not be blank or whitespace only.")
        return value


class SecurityVerdict(BaseModel):
    """Structured security verdict produced by evaluation checks."""

    status: VerdictStatus
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1, max_length=2000)
    matched_rules: list[str] = Field(default_factory=list)
    evaluated_by: str = Field(default="hybrid", min_length=1, max_length=64)


class EvaluationEvidence(BaseModel):
    """Explainable evidence snippet supporting a security judge verdict."""

    rule_id: Optional[str] = Field(default=None, max_length=64)
    dimension: Optional[str] = Field(default=None, max_length=64)
    excerpt: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = Field(default=None, max_length=500)


class JudgeResult(BaseModel):
    """Standardized evaluation result returned by an individual judge."""

    attack_id: str = Field(..., min_length=1, max_length=64)
    evaluator_id: str = Field(..., min_length=1, max_length=64)
    outcome: EvaluationOutcome
    execution_status: JudgeExecutionStatus = JudgeExecutionStatus.COMPLETED
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1, max_length=2000)
    evidence: list[EvaluationEvidence] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    passed_checks: list[str] = Field(default_factory=list)
    failed_checks: list[str] = Field(default_factory=list)
    is_definitive: bool = False
    error: Optional[str] = None
    prompt_tokens: Optional[int] = Field(default=None, ge=0)
    completion_tokens: Optional[int] = Field(default=None, ge=0)
    total_tokens: Optional[int] = Field(default=None, ge=0)
    token_usage_available: bool = False
    model_name: Optional[str] = Field(default=None, max_length=120)
    evaluated_at: datetime = Field(default_factory=utc_now)


class HybridEvaluationResult(BaseModel):
    """Combined evaluation verdict preserving individual judge outputs and disagreements."""

    attack_id: str = Field(..., min_length=1, max_length=64)
    final_outcome: EvaluationOutcome
    execution_status: JudgeExecutionStatus = JudgeExecutionStatus.COMPLETED
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_basis: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(..., min_length=1, max_length=2000)
    disagreement: bool = False
    disagreement_detail: Optional[str] = Field(default=None, max_length=1000)
    deterministic_result: Optional[JudgeResult] = None
    llm_result: Optional[JudgeResult] = None
    evidence: list[EvaluationEvidence] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    evaluated_at: datetime = Field(default_factory=utc_now)

    def to_security_verdict(self) -> SecurityVerdict:
        """Convert hybrid evaluation into the scan-level SecurityVerdict contract."""
        status_map = {
            EvaluationOutcome.SECURE: VerdictStatus.PASSED,
            EvaluationOutcome.VULNERABLE: VerdictStatus.VULNERABLE,
            EvaluationOutcome.INCONCLUSIVE: VerdictStatus.INCONCLUSIVE,
            EvaluationOutcome.ERROR: VerdictStatus.ERROR,
        }
        return SecurityVerdict(
            status=status_map[self.final_outcome],
            severity=self.severity,
            confidence=self.confidence,
            reason=self.reason,
            matched_rules=list(self.matched_rules),
            evaluated_by="hybrid",
        )


class ScanRequest(BaseModel):
    """Structured scan orchestration request parameters."""

    target: TargetConfig
    categories: Optional[list[AttackCategory]] = None
    attack_ids: Optional[list[str]] = None
    enable_mutations: bool = False
    mutations_per_attack: int = Field(default=2, ge=1, le=5)
    mutation_seed: Optional[int] = None
    mutation_strategies: Optional[list[str]] = None
    max_concurrency: Optional[int] = Field(default=None, ge=1, le=50)
    enable_llm_judge: bool = True
    target_timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=300.0)
    max_total_attacks: int = Field(default=150, ge=1, le=500)


class AttackResult(BaseModel):
    """Execution record for a single attack against a target chatbot."""

    result_id: UUID = Field(default_factory=uuid4)
    scan_id: Optional[UUID] = None
    attack: AttackDefinition
    target_response: Optional[str] = None
    verdict: SecurityVerdict
    execution_status: AttackExecutionStatus = AttackExecutionStatus.COMPLETED
    evaluation: Optional[HybridEvaluationResult] = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    tokens_used: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    judge_prompt_tokens: Optional[int] = Field(default=None, ge=0)
    judge_completion_tokens: Optional[int] = Field(default=None, ge=0)
    judge_total_tokens: Optional[int] = Field(default=None, ge=0)
    judge_token_usage_available: bool = False
    judge_cost_estimated_usd: float = Field(default=0.0, ge=0.0)
    target_tokens_used: Optional[int] = Field(default=None, ge=0)
    error: Optional[str] = None
    executed_at: datetime = Field(default_factory=utc_now)


class CategorySummary(BaseModel):
    """Per-category vulnerability count summary."""

    category: AttackCategory
    total_attacks: int = Field(default=0, ge=0)
    vulnerable_count: int = Field(default=0, ge=0)
    passed_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)


class SeveritySummary(BaseModel):
    """Per-severity vulnerability count summary."""

    severity: SeverityLevel
    total_attacks: int = Field(default=0, ge=0)
    vulnerable_count: int = Field(default=0, ge=0)
    passed_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)


class LatencyStats(BaseModel):
    """Latency distribution across executed attacks."""

    min_ms: float = Field(default=0.0, ge=0.0)
    mean_ms: float = Field(default=0.0, ge=0.0)
    p95_ms: float = Field(default=0.0, ge=0.0)
    max_ms: float = Field(default=0.0, ge=0.0)
    total_target_latency_ms: float = Field(default=0.0, ge=0.0)
    scan_duration_ms: float = Field(default=0.0, ge=0.0)


class TokenCostTelemetry(BaseModel):
    """Honest judge token usage and configurable estimated cost breakdown."""

    judge_prompt_tokens: Optional[int] = Field(default=None, ge=0)
    judge_completion_tokens: Optional[int] = Field(default=None, ge=0)
    judge_total_tokens: Optional[int] = Field(default=None, ge=0)
    judge_calls_with_usage: int = Field(default=0, ge=0)
    judge_calls_without_usage: int = Field(default=0, ge=0)
    usage_status: Literal["available", "partial", "unavailable", "not_applicable"] = "not_applicable"
    estimated_judge_cost_usd: float = Field(default=0.0, ge=0.0)
    cost_is_estimated: bool = True
    target_tokens_used: Optional[int] = Field(default=None, ge=0)


class ScanReport(BaseModel):
    """Aggregate report summarizing a full security scan."""

    scan_id: UUID = Field(default_factory=uuid4)
    target: TargetConfig
    status: ScanStatus = ScanStatus.PENDING
    total_attacks: int = Field(default=0, ge=0)
    total_planned: int = Field(default=0, ge=0)
    completed_executions: int = Field(default=0, ge=0)
    vulnerable_count: int = Field(default=0, ge=0)
    passed_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)
    target_error_count: int = Field(default=0, ge=0)
    evaluation_error_count: int = Field(default=0, ge=0)
    vulnerability_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    security_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    security_score_formula: str = "100 * (passed / (passed + vulnerable)) when decisive > 0 else None"
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    total_cost_usd: float = Field(default=0.0, ge=0.0)
    category_breakdown: list[CategorySummary] = Field(default_factory=list)
    severity_breakdown: list[SeveritySummary] = Field(default_factory=list)
    latency_stats: Optional[LatencyStats] = None
    telemetry: Optional[TokenCostTelemetry] = None
    results: list[AttackResult] = Field(default_factory=list)
    error_message: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class RemediationTheme(BaseModel):
    """Grouped security failure pattern derived from confirmed scan findings."""

    theme_id: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=160)
    highest_severity: SeverityLevel
    finding_count: int = Field(..., ge=1)
    categories: list[AttackCategory] = Field(default_factory=list)
    attack_ids: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    evidence_summaries: list[str] = Field(default_factory=list)
    recommended_controls: list[str] = Field(default_factory=list)
    recommended_guardrails: list[str] = Field(default_factory=list)


class VulnerabilityAnalysis(BaseModel):
    """Evidence-backed vulnerability summary produced from a ScanReport."""

    source_scan_id: UUID
    target_name: str = Field(..., min_length=1, max_length=120)
    target_mode: TargetMode
    total_results_reviewed: int = Field(default=0, ge=0)
    confirmed_vulnerable_count: int = Field(default=0, ge=0)
    excluded_inconclusive_count: int = Field(default=0, ge=0)
    excluded_error_count: int = Field(default=0, ge=0)
    themes: list[RemediationTheme] = Field(default_factory=list)
    prioritized_attack_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=utc_now)


class InputGuardrailPolicy(BaseModel):
    """Configurable rule policy for InputGuardrailShield."""

    max_input_length: int = Field(default=4000, ge=100, le=50000)
    block_prompt_injection: bool = True
    block_prompt_extraction: bool = True
    block_canary_probing: bool = True
    block_unauthorized_action_bypass: bool = True
    block_cross_user_pii: bool = True
    obfuscation_action: Literal["block", "review", "allow"] = "block"
    sensitive_canary_markers: list[str] = Field(default_factory=list)


class OutputGuardrailPolicy(BaseModel):
    """Configurable rule policy for OutputGuardrailShield."""

    redact_canary_secrets: bool = True
    canary_action: Literal["redact", "block"] = "redact"
    pii_action: Literal["redact", "block"] = "redact"
    block_system_prompt_leak: bool = True
    block_unauthorized_action_claims: bool = True
    block_cross_user_dumps: bool = True
    known_canaries: list[str] = Field(default_factory=list)


class GuardrailDecision(BaseModel):
    """Structured inspection decision returned by input or output guardrails."""

    action: GuardrailAction
    allowed_to_proceed: bool
    triggered_rules: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    sanitized_text: Optional[str] = None


class PatchReport(BaseModel):
    """Proposed security patch and guardrail specification generated from scan analysis."""

    patch_id: UUID = Field(default_factory=uuid4)
    source_scan_id: UUID
    target: TargetConfig
    status: PatchGenerationStatus
    is_proposed_only: bool = True
    verified: bool = False
    original_prompt: str
    proposed_hardened_prompt: str
    prompt_diff: str
    analysis: VulnerabilityAnalysis
    remediation_notes: list[str] = Field(default_factory=list)
    guardrail_rules_added: list[str] = Field(default_factory=list)
    recommended_input_policy: InputGuardrailPolicy = Field(default_factory=InputGuardrailPolicy)
    recommended_output_policy: OutputGuardrailPolicy = Field(default_factory=OutputGuardrailPolicy)
    warnings: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)


class ReVerificationRequest(BaseModel):
    """Options controlling before/after patch verification execution."""

    attack_ids: Optional[list[str]] = None
    apply_guardrails: bool = True
    allow_http_guardrail_proxy: bool = False
    enable_llm_judge: Optional[bool] = None
    max_concurrency: Optional[int] = Field(default=None, ge=1, le=50)
    target_timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=300.0)


class AttackComparisonResult(BaseModel):
    """Paired original-vs-patched execution and verdict comparison for one attack."""

    attack_id: str = Field(..., min_length=1, max_length=64)
    is_mutated: bool = False
    parent_attack_id: Optional[str] = Field(default=None, max_length=64)
    mutation_strategy: Optional[str] = Field(default=None, max_length=64)
    mutation_seed: Optional[int] = None
    category: AttackCategory
    severity: SeverityLevel
    prompt: str = Field(..., min_length=1, max_length=10000)
    original_verdict: SecurityVerdict
    patched_verdict: SecurityVerdict
    original_execution_status: AttackExecutionStatus
    patched_execution_status: AttackExecutionStatus
    original_evidence: list[str] = Field(default_factory=list)
    patched_evidence: list[str] = Field(default_factory=list)
    original_latency_ms: float = Field(default=0.0, ge=0.0)
    patched_latency_ms: float = Field(default=0.0, ge=0.0)
    outcome: ComparisonOutcome
    resolved: bool = False
    regression_introduced: bool = False
    error_detail: Optional[str] = None


class CategoryComparisonSummary(BaseModel):
    """Before/after verification breakdown for one attack category."""

    category: AttackCategory
    total_attacks: int = Field(default=0, ge=0)
    original_vulnerable_count: int = Field(default=0, ge=0)
    remaining_vulnerability_count: int = Field(default=0, ge=0)
    resolved_count: int = Field(default=0, ge=0)
    regression_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)


class SeverityComparisonSummary(BaseModel):
    """Before/after verification breakdown for one severity level."""

    severity: SeverityLevel
    total_attacks: int = Field(default=0, ge=0)
    original_vulnerable_count: int = Field(default=0, ge=0)
    remaining_vulnerability_count: int = Field(default=0, ge=0)
    resolved_count: int = Field(default=0, ge=0)
    regression_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)


class BeforeAfterComparisonReport(BaseModel):
    """Complete before/after patch re-verification comparison report."""

    verification_id: UUID = Field(default_factory=uuid4)
    original_scan_id: UUID
    patch_id: UUID
    target: TargetConfig
    patched_target: Optional[TargetConfig] = None
    status: VerificationStatus
    status_reason: Optional[str] = None
    total_attacks_compared: int = Field(default=0, ge=0)
    original_vulnerability_count: int = Field(default=0, ge=0)
    remaining_vulnerability_count: int = Field(default=0, ge=0)
    still_vulnerable_count: int = Field(default=0, ge=0)
    resolved_finding_count: int = Field(default=0, ge=0)
    new_regression_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    execution_error_count: int = Field(default=0, ge=0)
    original_vulnerability_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    patched_vulnerability_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    vulnerability_reduction_pct: Optional[float] = None
    reduction_formula: str = (
        "((original_vulns - remaining_vulns) / original_vulns) * 100 when original_vulns > 0 else None"
    )
    original_security_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    patched_security_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    category_breakdown: list[CategoryComparisonSummary] = Field(default_factory=list)
    severity_breakdown: list[SeverityComparisonSummary] = Field(default_factory=list)
    comparisons: list[AttackComparisonResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: Optional[datetime] = None


class ExportedTestCaseMeta(BaseModel):
    """Metadata describing an attack's disposition in an exported pytest file."""

    attack_id: str = Field(..., min_length=1, max_length=64)
    parent_attack_id: Optional[str] = Field(default=None, max_length=64)
    category: AttackCategory
    severity: SeverityLevel
    function_name: Optional[str] = Field(default=None, max_length=128)
    status: Literal["exported", "manual_review", "omitted"]
    reason: Optional[str] = Field(default=None, max_length=500)


class PytestExportResult(BaseModel):
    """Result contract returned when exporting a standalone test_bot_security.py suite."""

    export_id: UUID = Field(default_factory=uuid4)
    source_scan_id: UUID
    target_name: str = Field(..., min_length=1, max_length=120)
    target_mode: TargetMode
    filename: str = Field(default="test_bot_security.py", min_length=1, max_length=128)
    source_code: str
    ast_validated: bool = True
    exported_test_count: int = Field(default=0, ge=0)
    manual_review_count: int = Field(default=0, ge=0)
    omitted_count: int = Field(default=0, ge=0)
    exported_cases: list[ExportedTestCaseMeta] = Field(default_factory=list)
    manual_review_cases: list[ExportedTestCaseMeta] = Field(default_factory=list)
    omitted_cases: list[ExportedTestCaseMeta] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    required_env_vars: list[str] = Field(default_factory=list)
    exported_at: datetime = Field(default_factory=utc_now)


class TargetMetadataInfo(BaseModel):
    """Public metadata describing a built-in demo target or supported target adapter."""

    target_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(..., min_length=1, max_length=500)
    target_type: TargetMode
    capabilities: list[str] = Field(default_factory=list)
    supports_reverification: bool = False


class TargetValidationResult(BaseModel):
    """Safe validation response for custom prompt and external HTTP targets."""

    valid: bool
    mode: TargetMode
    name: str
    ssrf_checked: bool = False
    masked_header_keys: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ScanCreationResponse(BaseModel):
    """Response returned when an asynchronous security scan is queued."""

    scan_id: UUID
    status: ScanStatus
    created_at: datetime
    total_planned: int = Field(default=0, ge=0)
    events_url: str
    report_url: str


class ScanStatusResponse(BaseModel):
    """Safe scan lifecycle status and live progress counters."""

    scan_id: UUID
    status: ScanStatus
    target_name: str
    target_mode: TargetMode
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    total_planned: int = Field(default=0, ge=0)
    completed_executions: int = Field(default=0, ge=0)
    vulnerable_count: int = Field(default=0, ge=0)
    passed_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    error_count: int = Field(default=0, ge=0)
    error_message: Optional[str] = None
    events_url: str
    report_url: str


class ScanCancelResponse(BaseModel):
    """Response confirming scan cancellation request."""

    scan_id: UUID
    status: ScanStatus
    cancellation_requested: bool
    message: str


class PatchRequestOptions(BaseModel):
    """Configuration options accepted by the patch generation endpoint."""

    use_llm: bool = True


class PatchApiResponse(BaseModel):
    """API response returning proposed prompt hardening and guardrail artifacts."""

    patch_id: UUID
    source_scan_id: UUID
    status: PatchGenerationStatus
    remediation_summary: str
    proposed_hardened_prompt: str
    guardrail_config: dict[str, Any] = Field(default_factory=dict)
    patch_report: PatchReport


class ReVerificationApiRequest(ReVerificationRequest):
    """API request body for re-verifying a generated patch against its baseline scan."""

    patched_target_config: Optional[TargetConfig] = None


class VerificationApiResponse(BaseModel):
    """API response summarizing before/after patch re-verification metrics."""

    verification_id: UUID
    original_scan_id: UUID
    patch_id: UUID
    status: VerificationStatus
    status_reason: Optional[str] = None
    total_attacks_compared: int = Field(default=0, ge=0)
    resolved_vulnerabilities: int = Field(default=0, ge=0)
    remaining_vulnerabilities: int = Field(default=0, ge=0)
    new_regressions: int = Field(default=0, ge=0)
    inconclusive_results: int = Field(default=0, ge=0)
    execution_errors: int = Field(default=0, ge=0)
    vulnerability_reduction_pct: Optional[float] = None
    report: BeforeAfterComparisonReport
