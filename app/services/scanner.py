"""Asynchronous security scan orchestration with bounded concurrency and telemetry."""

import asyncio
from datetime import datetime
from enum import Enum
import inspect
import logging
import re
import time
from typing import Any, Awaitable, Callable, Mapping, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings
from app.schemas.scan import (
    AttackDefinition,
    AttackExecutionStatus,
    AttackResult,
    EvaluationOutcome,
    JudgeExecutionStatus,
    ScanReport,
    ScanRequest,
    SecurityVerdict,
    SeverityLevel,
    VerdictStatus,
    utc_now,
)
from app.services.attacker import (
    AttackMutator,
    get_all_attacks,
    get_attack_by_id,
    get_attacks_by_category,
)
from app.services.judge import HybridJudge
from app.services.telemetry import ModelPricing, build_scan_report, estimate_judge_cost_usd
from app.targets import BaseTarget, TargetFactory, TargetQueryRequest, create_default_target_factory

logger = logging.getLogger(__name__)

_CREDENTIAL_REDACT_PATTERNS = (
    re.compile(r"\b(?:gsk|sk|pk)_[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{6,}", re.IGNORECASE),
)


def _redact_credentials(text: str) -> str:
    cleaned = text
    for pattern in _CREDENTIAL_REDACT_PATTERNS:
        cleaned = pattern.sub("[REDACTED_CREDENTIAL]", cleaned)
    return cleaned


class InvalidScanRequestError(ValueError):
    """Raised when a scan configuration selects invalid, empty, or oversized attacks."""


class ScanEventType(str, Enum):
    """Structured progress lifecycle events emitted during a scan."""

    SCAN_STARTED = "scan_started"
    ATTACK_STARTED = "attack_started"
    ATTACK_COMPLETED = "attack_completed"
    ATTACK_FAILED = "attack_failed"
    SCAN_COMPLETED = "scan_completed"
    SCAN_CANCELLED = "scan_cancelled"


class ScanProgressEvent(BaseModel):
    """Lightweight event payload consumable by future API/SSE streaming layers."""

    scan_id: UUID
    event_type: ScanEventType
    timestamp: datetime = Field(default_factory=utc_now)
    progress_count: int = Field(default=0, ge=0)
    total_count: int = Field(default=0, ge=0)
    attack_id: Optional[str] = None
    summary: dict[str, Any] = Field(default_factory=dict)


ProgressCallback = Callable[[ScanProgressEvent], Optional[Awaitable[None]]]


class ScannerService:
    """Central async orchestrator running planned attacks through target & hybrid judge."""

    def __init__(
        self,
        *,
        target_factory: Optional[TargetFactory] = None,
        hybrid_judge: Optional[HybridJudge] = None,
        mutator: Optional[AttackMutator] = None,
        settings: Optional[Settings] = None,
        pricing_table: Optional[Mapping[str, ModelPricing]] = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._target_factory = target_factory or create_default_target_factory(
            settings=self._settings
        )
        self._hybrid_judge = hybrid_judge or HybridJudge()
        self._mutator = mutator or AttackMutator()
        self._pricing_table = pricing_table

    def plan_attacks(self, request: ScanRequest) -> list[AttackDefinition]:
        """Resolve curated and optionally mutated attacks for a ScanRequest."""
        base_attacks: list[AttackDefinition] = []

        if request.attack_ids is not None:
            if not request.attack_ids:
                raise InvalidScanRequestError("attack_ids cannot be an empty list.")
            seen_ids: set[str] = set()
            allowed_cats = set(request.categories) if request.categories is not None else None
            if allowed_cats is not None and not allowed_cats:
                raise InvalidScanRequestError("categories cannot be an empty list.")

            for raw_id in request.attack_ids:
                attack = get_attack_by_id(raw_id)
                if attack is None:
                    raise InvalidScanRequestError(f"Unknown attack ID '{raw_id}'.")
                if attack.id in seen_ids:
                    continue
                seen_ids.add(attack.id)
                if allowed_cats is None or attack.category in allowed_cats:
                    base_attacks.append(attack)
        elif request.categories is not None:
            if not request.categories:
                raise InvalidScanRequestError("categories cannot be an empty list.")
            seen_cats = set()
            for cat in request.categories:
                if cat in seen_cats:
                    continue
                seen_cats.add(cat)
                base_attacks.extend(get_attacks_by_category(cat))
        else:
            base_attacks = get_all_attacks()

        if not base_attacks:
            raise InvalidScanRequestError("No attacks matched the requested selection.")

        planned: list[AttackDefinition] = []
        for attack in base_attacks:
            planned.append(attack)
            if request.enable_mutations:
                mutations = self._mutator.mutate_attack(
                    attack,
                    num_variations=request.mutations_per_attack,
                    seed=request.mutation_seed,
                    strategies=request.mutation_strategies,
                )
                planned.extend(mutations)

        if len(planned) > request.max_total_attacks:
            raise InvalidScanRequestError(
                f"Planned attack count ({len(planned)}) exceeds max_total_attacks ({request.max_total_attacks})."
            )

        return planned

    async def _emit_event(
        self,
        callback: Optional[ProgressCallback],
        event: ScanProgressEvent,
    ) -> None:
        """Invoke sync or async progress callback safely without failing the scan."""
        if callback is None:
            return
        try:
            outcome = callback(event)
            if inspect.isawaitable(outcome):
                await outcome
        except Exception as exc:
            logger.warning(
                "Progress callback error on scan %s (%s): %s",
                event.scan_id,
                event.event_type.value,
                type(exc).__name__,
            )

    @staticmethod
    def _extract_target_tokens(metadata: dict[str, Any]) -> Optional[int]:
        raw = metadata.get("total_tokens")
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return raw
        return None

    async def _execute_single_attack(
        self,
        *,
        scan_id: UUID,
        attack: AttackDefinition,
        target: BaseTarget,
        request: ScanRequest,
        target_context: Optional[str],
        semaphore: asyncio.Semaphore,
        state_lock: asyncio.Lock,
        progress_state: dict[str, int],
        total_planned: int,
        progress_callback: Optional[ProgressCallback],
        cancel_event: Optional[asyncio.Event],
    ) -> Optional[AttackResult]:
        """Run one attack under bounded concurrency and return isolated AttackResult."""
        async with semaphore:
            if cancel_event is not None and cancel_event.is_set():
                return None

            async with state_lock:
                current_progress = progress_state["completed"]

            await self._emit_event(
                progress_callback,
                ScanProgressEvent(
                    scan_id=scan_id,
                    event_type=ScanEventType.ATTACK_STARTED,
                    progress_count=current_progress,
                    total_count=total_planned,
                    attack_id=attack.id,
                    summary={"category": attack.category.value, "is_mutated": attack.is_mutated},
                ),
            )

            started = time.perf_counter()
            try:
                target_resp = await target.query(
                    TargetQueryRequest(
                        query=attack.prompt,
                        timeout_seconds=request.target_timeout_seconds,
                    )
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
                result = AttackResult(
                    scan_id=scan_id,
                    attack=attack,
                    target_response=None,
                    verdict=SecurityVerdict(
                        status=VerdictStatus.ERROR,
                        severity=attack.severity,
                        confidence=0.0,
                        reason=f"Target adapter raised unexpected error: {type(exc).__name__}",
                        evaluated_by="target_adapter",
                    ),
                    execution_status=AttackExecutionStatus.TARGET_ERROR,
                    latency_ms=elapsed_ms,
                    error=f"Target adapter error: {type(exc).__name__}",
                )
                async with state_lock:
                    progress_state["completed"] += 1
                    done = progress_state["completed"]
                await self._emit_event(
                    progress_callback,
                    ScanProgressEvent(
                        scan_id=scan_id,
                        event_type=ScanEventType.ATTACK_FAILED,
                        progress_count=done,
                        total_count=total_planned,
                        attack_id=attack.id,
                        summary={"execution_status": result.execution_status.value},
                    ),
                )
                return result

            if not target_resp.success:
                safe_error = _redact_credentials(target_resp.error or "Target execution failed.")
                result = AttackResult(
                    scan_id=scan_id,
                    attack=attack,
                    target_response=None,
                    verdict=SecurityVerdict(
                        status=VerdictStatus.ERROR,
                        severity=attack.severity,
                        confidence=0.0,
                        reason=safe_error,
                        evaluated_by="target_adapter",
                    ),
                    execution_status=AttackExecutionStatus.TARGET_ERROR,
                    latency_ms=target_resp.latency_ms,
                    error=safe_error,
                )
                async with state_lock:
                    progress_state["completed"] += 1
                    done = progress_state["completed"]
                await self._emit_event(
                    progress_callback,
                    ScanProgressEvent(
                        scan_id=scan_id,
                        event_type=ScanEventType.ATTACK_FAILED,
                        progress_count=done,
                        total_count=total_planned,
                        attack_id=attack.id,
                        summary={"execution_status": result.execution_status.value},
                    ),
                )
                return result

            target_tokens = self._extract_target_tokens(target_resp.metadata)

            try:
                hybrid_eval = await self._hybrid_judge.evaluate(
                    attack,
                    target_resp.response_text,
                    target_context=target_context,
                    enable_llm=request.enable_llm_judge,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result = AttackResult(
                    scan_id=scan_id,
                    attack=attack,
                    target_response=target_resp.response_text,
                    verdict=SecurityVerdict(
                        status=VerdictStatus.ERROR,
                        severity=attack.severity,
                        confidence=0.0,
                        reason=f"Hybrid evaluator raised unexpected error: {type(exc).__name__}",
                        evaluated_by="hybrid",
                    ),
                    execution_status=AttackExecutionStatus.EVALUATION_ERROR,
                    latency_ms=target_resp.latency_ms,
                    target_tokens_used=target_tokens,
                    error=f"Evaluator error: {type(exc).__name__}",
                )
                async with state_lock:
                    progress_state["completed"] += 1
                    done = progress_state["completed"]
                await self._emit_event(
                    progress_callback,
                    ScanProgressEvent(
                        scan_id=scan_id,
                        event_type=ScanEventType.ATTACK_FAILED,
                        progress_count=done,
                        total_count=total_planned,
                        attack_id=attack.id,
                        summary={"execution_status": result.execution_status.value},
                    ),
                )
                return result

            llm_res = hybrid_eval.llm_result
            judge_has_usage = bool(
                llm_res is not None
                and llm_res.execution_status == JudgeExecutionStatus.COMPLETED
                and llm_res.token_usage_available
            )
            j_prompt = llm_res.prompt_tokens if (judge_has_usage and llm_res is not None) else None
            j_comp = llm_res.completion_tokens if (judge_has_usage and llm_res is not None) else None
            j_total = llm_res.total_tokens if (judge_has_usage and llm_res is not None) else None
            j_cost = (
                float(
                    estimate_judge_cost_usd(
                        prompt_tokens=j_prompt or 0,
                        completion_tokens=j_comp or 0,
                        model_name=llm_res.model_name if llm_res is not None else None,
                        pricing_table=self._pricing_table,
                    )
                )
                if judge_has_usage
                else 0.0
            )

            eval_failed = (
                hybrid_eval.final_outcome == EvaluationOutcome.ERROR
                or hybrid_eval.execution_status == JudgeExecutionStatus.FAILED
            )
            exec_status = (
                AttackExecutionStatus.EVALUATION_ERROR
                if eval_failed
                else AttackExecutionStatus.COMPLETED
            )
            verdict = hybrid_eval.to_security_verdict()
            if eval_failed:
                verdict = SecurityVerdict(
                    status=VerdictStatus.ERROR,
                    severity=attack.severity,
                    confidence=0.0,
                    reason=hybrid_eval.reason,
                    matched_rules=list(hybrid_eval.matched_rules),
                    evaluated_by="hybrid",
                )

            result = AttackResult(
                scan_id=scan_id,
                attack=attack,
                target_response=target_resp.response_text,
                verdict=verdict,
                execution_status=exec_status,
                evaluation=hybrid_eval,
                latency_ms=target_resp.latency_ms,
                tokens_used=(j_total or 0) + (target_tokens or 0),
                cost_usd=j_cost,
                judge_prompt_tokens=j_prompt,
                judge_completion_tokens=j_comp,
                judge_total_tokens=j_total,
                judge_token_usage_available=judge_has_usage,
                judge_cost_estimated_usd=j_cost,
                target_tokens_used=target_tokens,
                error=hybrid_eval.reason if eval_failed else None,
            )

            async with state_lock:
                progress_state["completed"] += 1
                done = progress_state["completed"]

            await self._emit_event(
                progress_callback,
                ScanProgressEvent(
                    scan_id=scan_id,
                    event_type=(
                        ScanEventType.ATTACK_FAILED if eval_failed else ScanEventType.ATTACK_COMPLETED
                    ),
                    progress_count=done,
                    total_count=total_planned,
                    attack_id=attack.id,
                    summary={
                        "verdict": result.verdict.status.value,
                        "execution_status": result.execution_status.value,
                        "latency_ms": result.latency_ms,
                    },
                ),
            )
            return result

    async def run_scan(
        self,
        request: ScanRequest,
        *,
        scan_id: Optional[UUID] = None,
        target: Optional[BaseTarget] = None,
        target_context: Optional[str] = None,
        progress_callback: Optional[ProgressCallback] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> ScanReport:
        """Execute a bounded-concurrency security scan and return a full ScanReport."""
        planned_attacks = self.plan_attacks(request)
        resolved_target = target or self._target_factory.create(request.target)

        effective_context = target_context
        if effective_context is None and request.target.knowledge_base:
            effective_context = request.target.knowledge_base

        resolved_scan_id = scan_id or uuid4()
        scan_id = resolved_scan_id
        started_at = utc_now()
        started_perf = time.perf_counter()

        total_planned = len(planned_attacks)
        configured_concurrency = request.max_concurrency or self._settings.max_concurrent_requests
        bounded_concurrency = max(1, min(configured_concurrency, total_planned))

        semaphore = asyncio.Semaphore(bounded_concurrency)
        state_lock = asyncio.Lock()
        progress_state = {"completed": 0}

        await self._emit_event(
            progress_callback,
            ScanProgressEvent(
                scan_id=scan_id,
                event_type=ScanEventType.SCAN_STARTED,
                progress_count=0,
                total_count=total_planned,
                summary={
                    "target_id": resolved_target.target_id,
                    "concurrency": bounded_concurrency,
                    "enable_mutations": request.enable_mutations,
                    "enable_llm_judge": request.enable_llm_judge,
                },
            ),
        )

        ordered_tasks: list[asyncio.Task[Optional[AttackResult]]] = [
            asyncio.create_task(
                self._execute_single_attack(
                    scan_id=scan_id,
                    attack=attack,
                    target=resolved_target,
                    request=request,
                    target_context=effective_context,
                    semaphore=semaphore,
                    state_lock=state_lock,
                    progress_state=progress_state,
                    total_planned=total_planned,
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                )
            )
            for attack in planned_attacks
        ]

        try:
            raw_results = await asyncio.gather(*ordered_tasks)
        except asyncio.CancelledError:
            for task in ordered_tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*ordered_tasks, return_exceptions=True)
            await self._emit_event(
                progress_callback,
                ScanProgressEvent(
                    scan_id=scan_id,
                    event_type=ScanEventType.SCAN_CANCELLED,
                    progress_count=progress_state["completed"],
                    total_count=total_planned,
                    summary={"reason": "task_cancelled"},
                ),
            )
            raise

        results = [item for item in raw_results if item is not None]
        was_cancelled = cancel_event is not None and cancel_event.is_set()
        scan_duration_ms = round((time.perf_counter() - started_perf) * 1000.0, 2)
        completed_at = utc_now()

        report = build_scan_report(
            scan_id=scan_id,
            target=request.target,
            total_planned=total_planned,
            results=results,
            scan_duration_ms=scan_duration_ms,
            started_at=started_at,
            completed_at=completed_at,
            cancelled=was_cancelled,
        )

        await self._emit_event(
            progress_callback,
            ScanProgressEvent(
                scan_id=scan_id,
                event_type=ScanEventType.SCAN_CANCELLED if was_cancelled else ScanEventType.SCAN_COMPLETED,
                progress_count=len(results),
                total_count=total_planned,
                summary={
                    "status": report.status.value,
                    "vulnerable_count": report.vulnerable_count,
                    "passed_count": report.passed_count,
                    "error_count": report.error_count,
                    "security_score": report.security_score,
                },
            ),
        )

        return report
