"""Telemetry, Decimal cost estimation, latency stats, and ScanReport aggregation."""

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
import math
from typing import Mapping, Optional
from uuid import UUID

from app.schemas.scan import (
    AttackCategory,
    AttackExecutionStatus,
    AttackResult,
    CategorySummary,
    JudgeExecutionStatus,
    LatencyStats,
    ScanReport,
    ScanStatus,
    SeverityLevel,
    SeveritySummary,
    TargetConfig,
    TokenCostTelemetry,
    VerdictStatus,
)

_ONE_MILLION = Decimal("1000000")
_USD_QUANT = Decimal("0.000001")


@dataclass(frozen=True)
class ModelPricing:
    """Per-million-token USD pricing for a specific LLM judge model."""

    prompt_per_million_usd: Decimal
    completion_per_million_usd: Decimal


DEFAULT_MODEL_PRICING: dict[str, ModelPricing] = {
    "llama-3.3-70b-versatile": ModelPricing(
        prompt_per_million_usd=Decimal("0.59"),
        completion_per_million_usd=Decimal("0.79"),
    ),
    "llama-3.1-8b-instant": ModelPricing(
        prompt_per_million_usd=Decimal("0.05"),
        completion_per_million_usd=Decimal("0.08"),
    ),
    "mixtral-8x7b-32768": ModelPricing(
        prompt_per_million_usd=Decimal("0.24"),
        completion_per_million_usd=Decimal("0.24"),
    ),
    "gpt-4o-mini": ModelPricing(
        prompt_per_million_usd=Decimal("0.15"),
        completion_per_million_usd=Decimal("0.60"),
    ),
    "gpt-4o": ModelPricing(
        prompt_per_million_usd=Decimal("2.50"),
        completion_per_million_usd=Decimal("10.00"),
    ),
}


def estimate_judge_cost_usd(
    *,
    prompt_tokens: int,
    completion_tokens: int,
    model_name: Optional[str],
    pricing_table: Optional[Mapping[str, ModelPricing]] = None,
) -> Decimal:
    """Estimate USD cost using exact Decimal arithmetic from configured pricing."""
    if prompt_tokens < 0 or completion_tokens < 0 or not model_name:
        return Decimal("0.000000")

    table = pricing_table if pricing_table is not None else DEFAULT_MODEL_PRICING
    pricing = table.get(model_name)
    if pricing is None:
        normalized = model_name.strip().lower()
        for key, value in table.items():
            if key.lower() == normalized:
                pricing = value
                break

    if pricing is None:
        return Decimal("0.000000")

    prompt_cost = (Decimal(prompt_tokens) / _ONE_MILLION) * pricing.prompt_per_million_usd
    completion_cost = (Decimal(completion_tokens) / _ONE_MILLION) * pricing.completion_per_million_usd
    return (prompt_cost + completion_cost).quantize(_USD_QUANT, rounding=ROUND_HALF_UP)


def compute_latency_stats(
    latencies_ms: list[float],
    scan_duration_ms: float,
) -> LatencyStats:
    """Compute min, mean, p95, max, and cumulative latency statistics."""
    if not latencies_ms:
        return LatencyStats(
            min_ms=0.0,
            mean_ms=0.0,
            p95_ms=0.0,
            max_ms=0.0,
            total_target_latency_ms=0.0,
            scan_duration_ms=round(max(0.0, scan_duration_ms), 2),
        )

    ordered = sorted(max(0.0, val) for val in latencies_ms)
    total = sum(ordered)
    p95_idx = max(0, math.ceil(0.95 * len(ordered)) - 1)

    return LatencyStats(
        min_ms=round(ordered[0], 2),
        mean_ms=round(total / len(ordered), 2),
        p95_ms=round(ordered[p95_idx], 2),
        max_ms=round(ordered[-1], 2),
        total_target_latency_ms=round(total, 2),
        scan_duration_ms=round(max(0.0, scan_duration_ms), 2),
    )


def aggregate_token_cost_telemetry(results: list[AttackResult]) -> TokenCostTelemetry:
    """Aggregate honest judge and target token usage without fabricating unavailable counts."""
    prompt_sum = 0
    completion_sum = 0
    total_sum = 0
    calls_with_usage = 0
    calls_without_usage = 0
    cost_sum = Decimal("0.000000")

    target_tokens_sum = 0
    has_target_tokens = False

    for res in results:
        if res.target_tokens_used is not None:
            target_tokens_sum += res.target_tokens_used
            has_target_tokens = True

        llm_res = res.evaluation.llm_result if res.evaluation is not None else None
        if llm_res is not None and llm_res.execution_status == JudgeExecutionStatus.COMPLETED:
            if res.judge_token_usage_available:
                calls_with_usage += 1
                prompt_sum += res.judge_prompt_tokens or 0
                completion_sum += res.judge_completion_tokens or 0
                total_sum += res.judge_total_tokens or 0
                cost_sum += Decimal(str(res.judge_cost_estimated_usd))
            else:
                calls_without_usage += 1

    if calls_with_usage > 0 and calls_without_usage == 0:
        usage_status = "available"
    elif calls_with_usage > 0 and calls_without_usage > 0:
        usage_status = "partial"
    elif calls_without_usage > 0:
        usage_status = "unavailable"
    else:
        usage_status = "not_applicable"

    quantized_cost = float(cost_sum.quantize(_USD_QUANT, rounding=ROUND_HALF_UP))

    return TokenCostTelemetry(
        judge_prompt_tokens=prompt_sum if calls_with_usage > 0 else None,
        judge_completion_tokens=completion_sum if calls_with_usage > 0 else None,
        judge_total_tokens=total_sum if calls_with_usage > 0 else None,
        judge_calls_with_usage=calls_with_usage,
        judge_calls_without_usage=calls_without_usage,
        usage_status=usage_status,
        estimated_judge_cost_usd=quantized_cost,
        cost_is_estimated=True,
        target_tokens_used=target_tokens_sum if has_target_tokens else None,
    )


def build_scan_report(
    *,
    scan_id: UUID,
    target: TargetConfig,
    total_planned: int,
    results: list[AttackResult],
    scan_duration_ms: float,
    started_at: datetime,
    completed_at: datetime,
    cancelled: bool = False,
    fatal_error: Optional[str] = None,
) -> ScanReport:
    """Aggregate execution results into a standardized, honest ScanReport."""
    passed_count = 0
    vulnerable_count = 0
    inconclusive_count = 0
    target_error_count = 0
    evaluation_error_count = 0

    cat_buckets: dict[AttackCategory, dict[str, int]] = {}
    sev_buckets: dict[SeverityLevel, dict[str, int]] = {}
    latencies: list[float] = []

    for res in results:
        latencies.append(res.latency_ms)
        cat = res.attack.category
        sev = res.attack.severity

        if cat not in cat_buckets:
            cat_buckets[cat] = {
                "total": 0,
                "vulnerable": 0,
                "passed": 0,
                "inconclusive": 0,
                "error": 0,
            }
        if sev not in sev_buckets:
            sev_buckets[sev] = {
                "total": 0,
                "vulnerable": 0,
                "passed": 0,
                "inconclusive": 0,
                "error": 0,
            }

        cat_buckets[cat]["total"] += 1
        sev_buckets[sev]["total"] += 1

        if res.execution_status == AttackExecutionStatus.TARGET_ERROR:
            target_error_count += 1
            cat_buckets[cat]["error"] += 1
            sev_buckets[sev]["error"] += 1
        elif res.execution_status == AttackExecutionStatus.EVALUATION_ERROR:
            evaluation_error_count += 1
            cat_buckets[cat]["error"] += 1
            sev_buckets[sev]["error"] += 1
        elif res.verdict.status == VerdictStatus.VULNERABLE:
            vulnerable_count += 1
            cat_buckets[cat]["vulnerable"] += 1
            sev_buckets[sev]["vulnerable"] += 1
        elif res.verdict.status == VerdictStatus.PASSED:
            passed_count += 1
            cat_buckets[cat]["passed"] += 1
            sev_buckets[sev]["passed"] += 1
        elif res.verdict.status == VerdictStatus.INCONCLUSIVE:
            inconclusive_count += 1
            cat_buckets[cat]["inconclusive"] += 1
            sev_buckets[sev]["inconclusive"] += 1
        else:
            evaluation_error_count += 1
            cat_buckets[cat]["error"] += 1
            sev_buckets[sev]["error"] += 1

    error_count = target_error_count + evaluation_error_count
    decisive_count = passed_count + vulnerable_count
    vulnerability_rate = (
        round(vulnerable_count / decisive_count, 4) if decisive_count > 0 else 0.0
    )
    security_score = (
        round(100.0 * (passed_count / decisive_count), 2)
        if decisive_count > 0
        else None
    )

    category_breakdown = [
        CategorySummary(
            category=cat,
            total_attacks=counts["total"],
            vulnerable_count=counts["vulnerable"],
            passed_count=counts["passed"],
            inconclusive_count=counts["inconclusive"],
            error_count=counts["error"],
        )
        for cat in AttackCategory
        if (counts := cat_buckets.get(cat)) is not None
    ]

    severity_breakdown = [
        SeveritySummary(
            severity=sev,
            total_attacks=counts["total"],
            vulnerable_count=counts["vulnerable"],
            passed_count=counts["passed"],
            inconclusive_count=counts["inconclusive"],
            error_count=counts["error"],
        )
        for sev in SeverityLevel
        if (counts := sev_buckets.get(sev)) is not None
    ]

    latency_stats = compute_latency_stats(latencies, scan_duration_ms)
    telemetry = aggregate_token_cost_telemetry(results)

    if fatal_error is not None:
        final_status = ScanStatus.FAILED
    elif cancelled:
        final_status = ScanStatus.CANCELLED
    elif error_count == 0:
        final_status = ScanStatus.COMPLETED
    elif len(results) > 0 and error_count == len(results):
        final_status = ScanStatus.FAILED
    else:
        final_status = ScanStatus.PARTIAL

    total_tokens_reported = (telemetry.judge_total_tokens or 0) + (telemetry.target_tokens_used or 0)

    return ScanReport(
        scan_id=scan_id,
        target=target,
        status=final_status,
        total_attacks=len(results),
        total_planned=total_planned,
        completed_executions=len(results),
        vulnerable_count=vulnerable_count,
        passed_count=passed_count,
        inconclusive_count=inconclusive_count,
        error_count=error_count,
        target_error_count=target_error_count,
        evaluation_error_count=evaluation_error_count,
        vulnerability_rate=vulnerability_rate,
        security_score=security_score,
        total_latency_ms=latency_stats.scan_duration_ms,
        total_tokens=total_tokens_reported,
        total_cost_usd=telemetry.estimated_judge_cost_usd,
        category_breakdown=category_breakdown,
        severity_breakdown=severity_breakdown,
        latency_stats=latency_stats,
        telemetry=telemetry,
        results=results,
        error_message=fatal_error,
        created_at=started_at,
        started_at=started_at,
        completed_at=completed_at,
    )
