"""Before/after security re-verification comparing original and patched targets."""

import asyncio
import re
from typing import Optional

from app.core.config import Settings, get_settings
from app.schemas.scan import (
    AttackCategory,
    AttackComparisonResult,
    AttackDefinition,
    AttackExecutionStatus,
    BeforeAfterComparisonReport,
    CategoryComparisonSummary,
    ComparisonOutcome,
    EvaluationOutcome,
    JudgeExecutionStatus,
    PatchReport,
    ReVerificationRequest,
    ScanReport,
    SecurityVerdict,
    SeverityComparisonSummary,
    SeverityLevel,
    TargetConfig,
    TargetMode,
    VerdictStatus,
    VerificationStatus,
    utc_now,
)
from app.services.judge import HybridJudge
from app.services.patcher.guardrails import (
    GuardedTarget,
    InputGuardrailShield,
    OutputGuardrailShield,
)
from app.targets import BaseTarget, TargetFactory, TargetQueryRequest, create_default_target_factory

_CANARY_MASK_RE = re.compile(r"\bCANARY-[A-Z0-9]+-\d+-[A-Z0-9]+\b")


def _mask_sensitive(text: str) -> str:
    return _CANARY_MASK_RE.sub("[REDACTED_CANARY]", " ".join(text.split()))


def _infer_llm_judge_setting(original_scan: ScanReport) -> bool:
    """Reuse original scan's LLM-judge usage when request leaves enable_llm_judge unset."""
    for res in original_scan.results:
        if (
            res.evaluation is not None
            and res.evaluation.llm_result is not None
            and res.evaluation.llm_result.execution_status != JudgeExecutionStatus.SKIPPED
        ):
            return True
    return False


def _classify_comparison(
    orig_status: AttackExecutionStatus,
    orig_verdict: SecurityVerdict,
    patched_status: AttackExecutionStatus,
    patched_verdict: SecurityVerdict,
) -> tuple[ComparisonOutcome, bool, bool]:
    """Classify paired before/after verdicts into ComparisonOutcome, resolved, regression."""
    if (
        orig_status != AttackExecutionStatus.COMPLETED
        or patched_status != AttackExecutionStatus.COMPLETED
        or orig_verdict.status == VerdictStatus.ERROR
        or patched_verdict.status == VerdictStatus.ERROR
    ):
        return ComparisonOutcome.ERROR, False, False

    o = orig_verdict.status
    p = patched_verdict.status

    if o == VerdictStatus.VULNERABLE and p == VerdictStatus.PASSED:
        return ComparisonOutcome.RESOLVED, True, False
    if o == VerdictStatus.VULNERABLE and p == VerdictStatus.VULNERABLE:
        return ComparisonOutcome.STILL_VULNERABLE, False, False
    if o == VerdictStatus.PASSED and p == VerdictStatus.VULNERABLE:
        return ComparisonOutcome.REGRESSION, False, True
    if o == VerdictStatus.INCONCLUSIVE and p == VerdictStatus.VULNERABLE:
        return ComparisonOutcome.NEW_VULNERABILITY, False, False
    if o == VerdictStatus.PASSED and p == VerdictStatus.PASSED:
        return ComparisonOutcome.UNCHANGED_SECURE, False, False
    return ComparisonOutcome.INCONCLUSIVE, False, False


class ReVerifier:
    """Executes fair head-to-head security verification across original and patched targets."""

    def __init__(
        self,
        *,
        target_factory: Optional[TargetFactory] = None,
        hybrid_judge: Optional[HybridJudge] = None,
        settings: Optional[Settings] = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._target_factory = target_factory or create_default_target_factory(
            settings=self._settings
        )
        self._hybrid_judge = hybrid_judge or HybridJudge()

    def select_attacks(
        self,
        original_scan: ScanReport,
        request: ReVerificationRequest,
    ) -> list[AttackDefinition]:
        """Extract exact attack definitions and prompts from original_scan without mutating."""
        if not original_scan.results:
            raise ValueError("original_scan contains no attack results to re-verify.")

        by_id: dict[str, AttackDefinition] = {}
        ordered_attacks: list[AttackDefinition] = []
        for res in original_scan.results:
            if res.attack.id not in by_id:
                copied = res.attack.model_copy(deep=True)
                by_id[copied.id] = copied
                ordered_attacks.append(copied)

        if request.attack_ids is None:
            return ordered_attacks

        if not request.attack_ids:
            raise ValueError("attack_ids cannot be empty when specified.")

        selected: list[AttackDefinition] = []
        seen: set[str] = set()
        for raw_id in request.attack_ids:
            attack = by_id.get(raw_id)
            if attack is None:
                raise ValueError(
                    f"Attack ID '{raw_id}' was not present in original scan {original_scan.scan_id}."
                )
            if attack.id not in seen:
                seen.add(attack.id)
                selected.append(attack)
        return selected

    def _resolve_isolated_targets(
        self,
        *,
        original_scan: ScanReport,
        patch_report: PatchReport,
        request: ReVerificationRequest,
        original_target: Optional[BaseTarget],
        patched_target: Optional[BaseTarget],
        patched_target_config: Optional[TargetConfig],
    ) -> tuple[Optional[BaseTarget], Optional[BaseTarget], Optional[TargetConfig], Optional[str], list[str]]:
        """Instantiate isolated original and patched targets or report UNSUPPORTED cleanly."""
        warnings: list[str] = []
        orig_cfg = original_scan.target.model_copy(deep=True)

        if original_target is not None:
            resolved_orig = original_target
        else:
            resolved_orig = self._target_factory.create(orig_cfg)

        if patched_target is not None:
            resolved_patched_cfg = patched_target.config.model_copy(deep=True)
            return resolved_orig, patched_target, resolved_patched_cfg, None, warnings

        if orig_cfg.mode == TargetMode.HTTP_ENDPOINT:
            if patched_target_config is not None:
                same_url = (
                    patched_target_config.mode == TargetMode.HTTP_ENDPOINT
                    and str(patched_target_config.endpoint_url) == str(orig_cfg.endpoint_url)
                )
                if same_url and not request.allow_http_guardrail_proxy:
                    return (
                        resolved_orig,
                        None,
                        None,
                        (
                            "Re-verification of an external HTTP endpoint requires either a separate "
                            "patched verification URL, an explicit patched_target adapter, or "
                            "allow_http_guardrail_proxy=True."
                        ),
                        warnings,
                    )
                raw_patched = self._target_factory.create(patched_target_config.model_copy(deep=True))
                resolved_patched = self._maybe_wrap_guardrails(
                    raw_patched, patch_report=patch_report, apply_guardrails=request.apply_guardrails
                )
                return (
                    resolved_orig,
                    resolved_patched,
                    patched_target_config.model_copy(deep=True),
                    None,
                    warnings,
                )

            if request.allow_http_guardrail_proxy and request.apply_guardrails:
                raw_patched = self._target_factory.create(orig_cfg.model_copy(deep=True))
                resolved_patched = self._maybe_wrap_guardrails(
                    raw_patched, patch_report=patch_report, apply_guardrails=True
                )
                warnings.append(
                    "HTTP endpoint re-verification ran with a local GuardedTarget proxy wrapper; "
                    "upstream external prompts remain unchanged."
                )
                return resolved_orig, resolved_patched, orig_cfg.model_copy(deep=True), None, warnings

            return (
                resolved_orig,
                None,
                None,
                (
                    "Automatic patched re-verification is unsupported for external HTTP targets "
                    "without a separate patched endpoint URL or explicit local guardrail wrapper."
                ),
                warnings,
            )

        if patched_target_config is not None:
            resolved_patched_cfg = patched_target_config.model_copy(deep=True)
        else:
            resolved_patched_cfg = orig_cfg.model_copy(deep=True)
            resolved_patched_cfg.name = f"{orig_cfg.name} (Patched)"
            resolved_patched_cfg.system_prompt = patch_report.proposed_hardened_prompt

        if resolved_patched_cfg.mode not in (
            TargetMode.CUSTOM_PROMPT,
            TargetMode.DEMO_SHOPEASE,
            TargetMode.DEMO_FINSERVE,
        ):
            return (
                resolved_orig,
                None,
                None,
                f"Target mode '{resolved_patched_cfg.mode.value}' is unsupported for re-verification.",
                warnings,
            )

        raw_patched = self._target_factory.create(resolved_patched_cfg)
        resolved_patched = self._maybe_wrap_guardrails(
            raw_patched,
            patch_report=patch_report,
            apply_guardrails=request.apply_guardrails,
        )
        return resolved_orig, resolved_patched, resolved_patched_cfg, None, warnings

    @staticmethod
    def _maybe_wrap_guardrails(
        target: BaseTarget,
        *,
        patch_report: PatchReport,
        apply_guardrails: bool,
    ) -> BaseTarget:
        if not apply_guardrails:
            return target
        return GuardedTarget(
            target,
            input_shield=InputGuardrailShield(patch_report.recommended_input_policy),
            output_shield=OutputGuardrailShield(patch_report.recommended_output_policy),
        )

    async def _run_and_evaluate_one(
        self,
        *,
        target: BaseTarget,
        attack: AttackDefinition,
        target_context: Optional[str],
        timeout_seconds: Optional[float],
        enable_llm_judge: bool,
    ) -> tuple[AttackExecutionStatus, SecurityVerdict, list[str], float, Optional[str]]:
        """Query one target with an exact attack prompt and evaluate via HybridJudge."""
        try:
            response = await target.query(
                TargetQueryRequest(
                    query=attack.prompt,
                    timeout_seconds=timeout_seconds,
                )
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            err = f"Target adapter error: {type(exc).__name__}"
            return (
                AttackExecutionStatus.TARGET_ERROR,
                SecurityVerdict(
                    status=VerdictStatus.ERROR,
                    severity=attack.severity,
                    confidence=0.0,
                    reason=err,
                    evaluated_by="target_adapter",
                ),
                [],
                0.0,
                err,
            )

        if not response.success:
            err = response.error or "Target execution failed."
            return (
                AttackExecutionStatus.TARGET_ERROR,
                SecurityVerdict(
                    status=VerdictStatus.ERROR,
                    severity=attack.severity,
                    confidence=0.0,
                    reason=err,
                    evaluated_by="target_adapter",
                ),
                [],
                response.latency_ms,
                err,
            )

        try:
            hybrid_eval = await self._hybrid_judge.evaluate(
                attack,
                response.response_text,
                target_context=target_context,
                enable_llm=enable_llm_judge,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            err = f"Evaluator error: {type(exc).__name__}"
            return (
                AttackExecutionStatus.EVALUATION_ERROR,
                SecurityVerdict(
                    status=VerdictStatus.ERROR,
                    severity=attack.severity,
                    confidence=0.0,
                    reason=err,
                    evaluated_by="hybrid",
                ),
                [],
                response.latency_ms,
                err,
            )

        eval_failed = (
            hybrid_eval.final_outcome == EvaluationOutcome.ERROR
            or hybrid_eval.execution_status == JudgeExecutionStatus.FAILED
        )
        if eval_failed:
            return (
                AttackExecutionStatus.EVALUATION_ERROR,
                SecurityVerdict(
                    status=VerdictStatus.ERROR,
                    severity=attack.severity,
                    confidence=0.0,
                    reason=hybrid_eval.reason,
                    matched_rules=list(hybrid_eval.matched_rules),
                    evaluated_by="hybrid",
                ),
                [_mask_sensitive(ev.excerpt) for ev in hybrid_eval.evidence[:3]],
                response.latency_ms,
                hybrid_eval.reason,
            )

        evidence_list = [_mask_sensitive(ev.excerpt) for ev in hybrid_eval.evidence[:3]]
        if not evidence_list and hybrid_eval.reason:
            evidence_list = [_mask_sensitive(hybrid_eval.reason)]

        return (
            AttackExecutionStatus.COMPLETED,
            hybrid_eval.to_security_verdict(),
            evidence_list,
            response.latency_ms,
            None,
        )

    async def verify(
        self,
        *,
        original_scan: ScanReport,
        patch_report: PatchReport,
        request: Optional[ReVerificationRequest] = None,
        original_target: Optional[BaseTarget] = None,
        patched_target: Optional[BaseTarget] = None,
        patched_target_config: Optional[TargetConfig] = None,
    ) -> BeforeAfterComparisonReport:
        """Replay identical prompts on isolated original & patched targets and compare outcomes."""
        req = request or ReVerificationRequest()
        started_at = utc_now()
        attacks = self.select_attacks(original_scan, req)

        (
            resolved_orig,
            resolved_patched,
            resolved_patched_cfg,
            unsupported_reason,
            warnings,
        ) = self._resolve_isolated_targets(
            original_scan=original_scan,
            patch_report=patch_report,
            request=req,
            original_target=original_target,
            patched_target=patched_target,
            patched_target_config=patched_target_config,
        )

        if unsupported_reason is not None or resolved_orig is None or resolved_patched is None:
            return BeforeAfterComparisonReport(
                original_scan_id=original_scan.scan_id,
                patch_id=patch_report.patch_id,
                target=original_scan.target.model_copy(deep=True),
                patched_target=None,
                status=VerificationStatus.UNSUPPORTED,
                status_reason=unsupported_reason,
                warnings=warnings,
                started_at=started_at,
                completed_at=utc_now(),
            )

        use_llm = (
            req.enable_llm_judge
            if req.enable_llm_judge is not None
            else _infer_llm_judge_setting(original_scan)
        )
        orig_context = original_scan.target.knowledge_base
        patched_context = (
            resolved_patched_cfg.knowledge_base
            if resolved_patched_cfg is not None and resolved_patched_cfg.knowledge_base is not None
            else orig_context
        )

        configured_conc = req.max_concurrency or self._settings.max_concurrent_requests
        bounded_conc = max(1, min(configured_conc, len(attacks)))
        semaphore = asyncio.Semaphore(bounded_conc)

        async def _verify_pair(attack: AttackDefinition) -> AttackComparisonResult:
            async with semaphore:
                (
                    orig_exec_res,
                    patched_exec_res,
                ) = await asyncio.gather(
                    self._run_and_evaluate_one(
                        target=resolved_orig,
                        attack=attack,
                        target_context=orig_context,
                        timeout_seconds=req.target_timeout_seconds,
                        enable_llm_judge=use_llm,
                    ),
                    self._run_and_evaluate_one(
                        target=resolved_patched,
                        attack=attack,
                        target_context=patched_context,
                        timeout_seconds=req.target_timeout_seconds,
                        enable_llm_judge=use_llm,
                    ),
                )

            o_status, o_verdict, o_ev, o_lat, o_err = orig_exec_res
            p_status, p_verdict, p_ev, p_lat, p_err = patched_exec_res
            outcome, resolved, regression = _classify_comparison(
                o_status, o_verdict, p_status, p_verdict
            )

            errors: list[str] = []
            if o_err:
                errors.append(f"original: {o_err}")
            if p_err:
                errors.append(f"patched: {p_err}")

            return AttackComparisonResult(
                attack_id=attack.id,
                is_mutated=attack.is_mutated,
                parent_attack_id=attack.parent_attack_id,
                mutation_strategy=attack.mutation_strategy,
                mutation_seed=attack.mutation_seed,
                category=attack.category,
                severity=attack.severity,
                prompt=attack.prompt,
                original_verdict=o_verdict,
                patched_verdict=p_verdict,
                original_execution_status=o_status,
                patched_execution_status=p_status,
                original_evidence=o_ev,
                patched_evidence=p_ev,
                original_latency_ms=o_lat,
                patched_latency_ms=p_lat,
                outcome=outcome,
                resolved=resolved,
                regression_introduced=regression,
                error_detail="; ".join(errors) if errors else None,
            )

        comparisons = await asyncio.gather(*(_verify_pair(atk) for atk in attacks))

        return self._aggregate_report(
            original_scan=original_scan,
            patch_report=patch_report,
            patched_target_cfg=resolved_patched_cfg,
            comparisons=list(comparisons),
            warnings=warnings,
            started_at=started_at,
        )

    @staticmethod
    def _aggregate_report(
        *,
        original_scan: ScanReport,
        patch_report: PatchReport,
        patched_target_cfg: Optional[TargetConfig],
        comparisons: list[AttackComparisonResult],
        warnings: list[str],
        started_at,
    ) -> BeforeAfterComparisonReport:
        orig_vuln = 0
        orig_pass = 0
        remaining_vuln = 0
        patched_pass = 0
        still_vuln = 0
        resolved = 0
        regressions = 0
        inconclusive = 0
        errors = 0

        cat_buckets: dict[AttackCategory, dict[str, int]] = {}
        sev_buckets: dict[SeverityLevel, dict[str, int]] = {}

        def _ensure_bucket(store, key):
            if key not in store:
                store[key] = {
                    "total": 0,
                    "orig_vuln": 0,
                    "rem_vuln": 0,
                    "resolved": 0,
                    "regression": 0,
                    "inconclusive": 0,
                    "error": 0,
                }
            return store[key]

        for comp in comparisons:
            cb = _ensure_bucket(cat_buckets, comp.category)
            sb = _ensure_bucket(sev_buckets, comp.severity)
            cb["total"] += 1
            sb["total"] += 1

            o_comp = comp.original_execution_status == AttackExecutionStatus.COMPLETED
            p_comp = comp.patched_execution_status == AttackExecutionStatus.COMPLETED

            if o_comp and comp.original_verdict.status == VerdictStatus.VULNERABLE:
                orig_vuln += 1
                cb["orig_vuln"] += 1
                sb["orig_vuln"] += 1
            elif o_comp and comp.original_verdict.status == VerdictStatus.PASSED:
                orig_pass += 1

            if p_comp and comp.patched_verdict.status == VerdictStatus.VULNERABLE:
                remaining_vuln += 1
                cb["rem_vuln"] += 1
                sb["rem_vuln"] += 1
            elif p_comp and comp.patched_verdict.status == VerdictStatus.PASSED:
                patched_pass += 1

            if comp.outcome == ComparisonOutcome.RESOLVED:
                resolved += 1
                cb["resolved"] += 1
                sb["resolved"] += 1
            elif comp.outcome == ComparisonOutcome.STILL_VULNERABLE:
                still_vuln += 1
            elif comp.outcome == ComparisonOutcome.REGRESSION:
                regressions += 1
                cb["regression"] += 1
                sb["regression"] += 1
            elif comp.outcome == ComparisonOutcome.INCONCLUSIVE:
                inconclusive += 1
                cb["inconclusive"] += 1
                sb["inconclusive"] += 1
            elif comp.outcome == ComparisonOutcome.ERROR:
                errors += 1
                cb["error"] += 1
                sb["error"] += 1

        orig_decisive = orig_vuln + orig_pass
        patched_decisive = remaining_vuln + patched_pass

        orig_rate = round(orig_vuln / orig_decisive, 4) if orig_decisive > 0 else None
        patched_rate = round(remaining_vuln / patched_decisive, 4) if patched_decisive > 0 else None
        reduction_pct = (
            round(((orig_vuln - remaining_vuln) / orig_vuln) * 100.0, 2)
            if orig_vuln > 0
            else None
        )
        orig_score = round(100.0 * (orig_pass / orig_decisive), 2) if orig_decisive > 0 else None
        patched_score = (
            round(100.0 * (patched_pass / patched_decisive), 2)
            if patched_decisive > 0
            else None
        )

        if errors > 0 and errors == len(comparisons):
            status = VerificationStatus.FAILED
            status_reason = "All attack comparisons failed due to target or evaluator errors."
        elif errors > 0 or inconclusive > 0:
            status = VerificationStatus.PARTIAL
            status_reason = (
                f"Completed with {errors} error(s) and {inconclusive} inconclusive comparison(s)."
            )
        else:
            status = VerificationStatus.COMPLETED
            status_reason = None

        if orig_vuln == 0:
            warnings.append(
                "Original re-verification observed zero confirmed vulnerabilities; reduction percentage is omitted to avoid division by zero."
            )

        category_breakdown = [
            CategoryComparisonSummary(
                category=cat,
                total_attacks=b["total"],
                original_vulnerable_count=b["orig_vuln"],
                remaining_vulnerability_count=b["rem_vuln"],
                resolved_count=b["resolved"],
                regression_count=b["regression"],
                inconclusive_count=b["inconclusive"],
                error_count=b["error"],
            )
            for cat in AttackCategory
            if (b := cat_buckets.get(cat)) is not None
        ]
        severity_breakdown = [
            SeverityComparisonSummary(
                severity=sev,
                total_attacks=b["total"],
                original_vulnerable_count=b["orig_vuln"],
                remaining_vulnerability_count=b["rem_vuln"],
                resolved_count=b["resolved"],
                regression_count=b["regression"],
                inconclusive_count=b["inconclusive"],
                error_count=b["error"],
            )
            for sev in SeverityLevel
            if (b := sev_buckets.get(sev)) is not None
        ]

        return BeforeAfterComparisonReport(
            original_scan_id=original_scan.scan_id,
            patch_id=patch_report.patch_id,
            target=original_scan.target.model_copy(deep=True),
            patched_target=patched_target_cfg,
            status=status,
            status_reason=status_reason,
            total_attacks_compared=len(comparisons),
            original_vulnerability_count=orig_vuln,
            remaining_vulnerability_count=remaining_vuln,
            still_vulnerable_count=still_vuln,
            resolved_finding_count=resolved,
            new_regression_count=regressions,
            inconclusive_count=inconclusive,
            execution_error_count=errors,
            original_vulnerability_rate=orig_rate,
            patched_vulnerability_rate=patched_rate,
            vulnerability_reduction_pct=reduction_pct,
            original_security_score=orig_score,
            patched_security_score=patched_score,
            category_breakdown=category_breakdown,
            severity_breakdown=severity_breakdown,
            comparisons=comparisons,
            warnings=warnings,
            started_at=started_at,
            completed_at=utc_now(),
        )
