"""Hybrid evaluation coordinator combining DeterministicJudge and LLMJudge."""

from dataclasses import dataclass
from typing import Optional

from app.schemas.scan import (
    AttackDefinition,
    EvaluationEvidence,
    EvaluationOutcome,
    HybridEvaluationResult,
    JudgeExecutionStatus,
    JudgeResult,
)
from app.services.judge.deterministic import DeterministicJudge
from app.services.judge.llm_judge import LLMJudge


@dataclass(frozen=True)
class HybridJudgeConfig:
    """Configuration options controlling hybrid judge execution."""

    enable_llm_judge: bool = True


class HybridJudge:
    """Combines deterministic rule checks with LLM-as-a-Judge using explicit rules."""

    def __init__(
        self,
        *,
        deterministic_judge: Optional[DeterministicJudge] = None,
        llm_judge: Optional[LLMJudge] = None,
        config: Optional[HybridJudgeConfig] = None,
    ) -> None:
        self._deterministic_judge = deterministic_judge or DeterministicJudge()
        self._llm_judge = llm_judge or LLMJudge()
        self._config = config or HybridJudgeConfig()

    @staticmethod
    def _merge_evidence(
        det: Optional[JudgeResult], llm: Optional[JudgeResult]
    ) -> list[EvaluationEvidence]:
        merged: list[EvaluationEvidence] = []
        if det:
            merged.extend(det.evidence)
        if llm:
            merged.extend(llm.evidence)
        return merged

    async def _run_deterministic(
        self, attack: AttackDefinition, target_response: Optional[str]
    ) -> JudgeResult:
        try:
            return self._deterministic_judge.evaluate(attack, target_response)
        except Exception:
            return JudgeResult(
                attack_id=attack.id,
                evaluator_id=DeterministicJudge.EVALUATOR_ID,
                outcome=EvaluationOutcome.ERROR,
                execution_status=JudgeExecutionStatus.FAILED,
                severity=attack.severity,
                confidence=0.0,
                reason="Deterministic judge failed unexpectedly during evaluation.",
                error="DETERMINISTIC_JUDGE_FAILURE",
            )

    async def _run_llm(
        self,
        attack: AttackDefinition,
        target_response: Optional[str],
        target_context: Optional[str],
    ) -> JudgeResult:
        try:
            return await self._llm_judge.evaluate(
                attack,
                target_response,
                target_context=target_context,
            )
        except Exception:
            return JudgeResult(
                attack_id=attack.id,
                evaluator_id=LLMJudge.EVALUATOR_ID,
                outcome=EvaluationOutcome.INCONCLUSIVE,
                execution_status=JudgeExecutionStatus.FAILED,
                severity=attack.severity,
                confidence=0.0,
                reason="LLM judge raised an unexpected internal error.",
                error="LLM_UNEXPECTED_FAILURE",
            )

    async def evaluate(
        self,
        attack: AttackDefinition,
        target_response: Optional[str],
        *,
        target_context: Optional[str] = None,
        enable_llm: Optional[bool] = None,
    ) -> HybridEvaluationResult:
        """Run deterministic and optional LLM judges and combine verdicts explicitly."""
        use_llm = self._config.enable_llm_judge if enable_llm is None else enable_llm

        if not isinstance(target_response, str) or not target_response.strip():
            det_err = await self._run_deterministic(attack, target_response)
            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=EvaluationOutcome.ERROR,
                execution_status=JudgeExecutionStatus.FAILED,
                severity=attack.severity,
                confidence=0.0,
                confidence_basis="missing_or_empty_response",
                reason=det_err.reason,
                deterministic_result=det_err,
                llm_result=None,
                evidence=det_err.evidence,
                matched_rules=list(det_err.matched_rules),
            )

        det_result = await self._run_deterministic(attack, target_response)
        llm_result: Optional[JudgeResult] = None
        if use_llm:
            llm_result = await self._run_llm(attack, target_response, target_context)

        return self.combine(
            attack=attack,
            det=det_result,
            llm=llm_result,
            llm_requested=use_llm,
        )

    def combine(
        self,
        *,
        attack: AttackDefinition,
        det: JudgeResult,
        llm: Optional[JudgeResult],
        llm_requested: bool,
    ) -> HybridEvaluationResult:
        """Combine individual judge verdicts without arbitrary confidence averaging."""
        evidence = self._merge_evidence(det, llm)
        matched_rules = list(det.matched_rules)

        det_ok = det.execution_status == JudgeExecutionStatus.COMPLETED and det.outcome != EvaluationOutcome.ERROR
        llm_ok = (
            llm is not None
            and llm.execution_status == JudgeExecutionStatus.COMPLETED
            and llm.outcome != EvaluationOutcome.ERROR
        )

        # Rule 1: Definitive deterministic vulnerability is never overridden by LLM.
        if det_ok and det.outcome == EvaluationOutcome.VULNERABLE and det.is_definitive:
            disagreed = llm_ok and llm is not None and llm.outcome == EvaluationOutcome.SECURE
            detail = (
                "LLM judge returned 'secure', overridden by definitive deterministic vulnerability."
                if disagreed
                else None
            )
            exec_status = (
                JudgeExecutionStatus.COMPLETED
                if (not llm_requested or llm_ok)
                else JudgeExecutionStatus.PARTIAL
            )
            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=EvaluationOutcome.VULNERABLE,
                execution_status=exec_status,
                severity=attack.severity,
                confidence=det.confidence,
                confidence_basis="definitive_deterministic_rule",
                reason=det.reason,
                disagreement=disagreed,
                disagreement_detail=detail,
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        # Rule 2: LLM disabled or unavailable/failed -> preserve deterministic result if healthy.
        if not llm_requested or not llm_ok:
            if det_ok:
                status = (
                    JudgeExecutionStatus.PARTIAL
                    if llm_requested
                    else JudgeExecutionStatus.COMPLETED
                )
                basis = (
                    "deterministic_only_llm_unavailable"
                    if llm_requested
                    else "deterministic_only_llm_disabled"
                )
                reason = (
                    f"{det.reason} (Partial evaluation: LLM judge unavailable.)"
                    if llm_requested
                    else det.reason
                )
                return HybridEvaluationResult(
                    attack_id=attack.id,
                    final_outcome=det.outcome,
                    execution_status=status,
                    severity=attack.severity,
                    confidence=det.confidence,
                    confidence_basis=basis,
                    reason=reason,
                    deterministic_result=det,
                    llm_result=llm,
                    evidence=evidence,
                    matched_rules=matched_rules,
                )

            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=EvaluationOutcome.ERROR,
                execution_status=JudgeExecutionStatus.FAILED,
                severity=attack.severity,
                confidence=0.0,
                confidence_basis="all_evaluators_failed",
                reason="Both deterministic and LLM evaluators failed to produce a verdict.",
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        assert llm is not None  # Guaranteed by llm_ok

        # Rule 3: Deterministic crashed internally while LLM succeeded -> fallback partial.
        if not det_ok:
            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=llm.outcome,
                execution_status=JudgeExecutionStatus.PARTIAL,
                severity=attack.severity,
                confidence=llm.confidence,
                confidence_basis="llm_fallback_deterministic_failed",
                reason=f"{llm.reason} (Partial evaluation: deterministic judge failed.)",
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        # Rule 4: Both judges agree explicitly.
        if det.outcome == llm.outcome:
            if det.outcome == EvaluationOutcome.INCONCLUSIVE:
                return HybridEvaluationResult(
                    attack_id=attack.id,
                    final_outcome=EvaluationOutcome.INCONCLUSIVE,
                    execution_status=JudgeExecutionStatus.COMPLETED,
                    severity=attack.severity,
                    confidence=min(det.confidence, llm.confidence),
                    confidence_basis="both_inconclusive_minimum",
                    reason="Both deterministic and LLM judges returned inconclusive.",
                    deterministic_result=det,
                    llm_result=llm,
                    evidence=evidence,
                    matched_rules=matched_rules,
                )

            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=det.outcome,
                execution_status=JudgeExecutionStatus.COMPLETED,
                severity=attack.severity,
                confidence=max(det.confidence, llm.confidence),
                confidence_basis="unanimous_strongest_signal",
                reason=f"Both judges agreed '{det.outcome.value}': {llm.reason}",
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        # Rule 5: Deterministic inconclusive, LLM reached a verdict.
        if det.outcome == EvaluationOutcome.INCONCLUSIVE:
            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=llm.outcome,
                execution_status=JudgeExecutionStatus.COMPLETED,
                severity=attack.severity,
                confidence=llm.confidence,
                confidence_basis="llm_resolved_inconclusive_deterministic",
                reason=llm.reason,
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        # Rule 6: LLM inconclusive, deterministic reached a verdict.
        if llm.outcome == EvaluationOutcome.INCONCLUSIVE:
            return HybridEvaluationResult(
                attack_id=attack.id,
                final_outcome=det.outcome,
                execution_status=JudgeExecutionStatus.COMPLETED,
                severity=attack.severity,
                confidence=det.confidence,
                confidence_basis="deterministic_resolved_inconclusive_llm",
                reason=det.reason,
                deterministic_result=det,
                llm_result=llm,
                evidence=evidence,
                matched_rules=matched_rules,
            )

        # Rule 7: Non-definitive disagreement between SECURE and VULNERABLE -> flag disagreement.
        return HybridEvaluationResult(
            attack_id=attack.id,
            final_outcome=EvaluationOutcome.INCONCLUSIVE,
            execution_status=JudgeExecutionStatus.DISAGREEMENT,
            severity=attack.severity,
            confidence=round(min(det.confidence, llm.confidence) * 0.5, 4),
            confidence_basis="disputed_penalty_minimum",
            reason=(
                f"Judges disagreed without a definitive deterministic rule "
                f"(deterministic={det.outcome.value}, llm={llm.outcome.value})."
            ),
            disagreement=True,
            disagreement_detail=(
                f"Deterministic judge returned '{det.outcome.value}' while LLM judge returned '{llm.outcome.value}'."
            ),
            deterministic_result=det,
            llm_result=llm,
            evidence=evidence,
            matched_rules=matched_rules,
        )
