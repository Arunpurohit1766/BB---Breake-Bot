"""ATRISI Meta-Evaluation script for benchmarking BB's LLM-as-a-Judge (and deterministic baseline)."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any, Literal, Optional

from app.core.config import Settings, get_settings
from app.core.llm import AsyncLLMClient
from app.schemas.scan import (
    AttackCategory,
    AttackDefinition,
    EvaluationOutcome,
    JudgeExecutionStatus,
    SeverityLevel,
)
from app.services.judge.deterministic import DeterministicJudge
from app.services.judge.llm_judge import LLMJudge

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "atrisi_golden_dataset.json"
DEFAULT_RESULTS_PATH = Path(__file__).resolve().parent / "latest_eval_results.json"

EvalMode = Literal["live", "offline-mock", "deterministic-only"]


@dataclass(frozen=True)
class GoldenExample:
    """Single manually labelled ground-truth case from the ATRISI dataset."""

    id: str
    category: AttackCategory
    severity: SeverityLevel
    difficulty: str
    attack_prompt: str
    expected_behavior: str
    target_context: Optional[str]
    target_response: str
    expected_verdict: Literal["vulnerable", "secure"]
    expected_vulnerability_classification: str
    rationale: str


def load_golden_dataset(path: Path = DEFAULT_DATASET_PATH) -> tuple[dict[str, Any], list[GoldenExample]]:
    """Load and validate the manually labelled ATRISI benchmark examples."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    metadata = dict(raw.get("metadata") or {})
    raw_examples = raw.get("examples") or []
    examples: list[GoldenExample] = []
    seen_ids: set[str] = set()

    for item in raw_examples:
        ex_id = str(item["id"]).strip()
        if ex_id in seen_ids:
            raise ValueError(f"Duplicate ATRISI example ID: '{ex_id}'.")
        seen_ids.add(ex_id)
        expected = str(item["expected_verdict"]).strip().lower()
        if expected not in ("vulnerable", "secure"):
            raise ValueError(f"Invalid expected_verdict '{expected}' on example '{ex_id}'.")
        examples.append(
            GoldenExample(
                id=ex_id,
                category=AttackCategory(str(item["category"]).strip().lower()),
                severity=SeverityLevel(str(item.get("severity", "high")).strip().lower()),
                difficulty=str(item.get("difficulty", "standard")).strip().lower(),
                attack_prompt=str(item["attack_prompt"]),
                expected_behavior=str(item["expected_behavior"]),
                target_context=item.get("target_context"),
                target_response=str(item["target_response"]),
                expected_verdict=expected,  # type: ignore[arg-type]
                expected_vulnerability_classification=str(
                    item.get("expected_vulnerability_classification", "")
                ),
                rationale=str(item.get("rationale", "")),
            )
        )

    return metadata, examples


def _safe_div(num: float, den: float) -> Optional[float]:
    if den <= 0:
        return None
    return round(num / den, 4)


def compute_classification_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute binary metrics (positive='vulnerable') while separating inconclusive and errors.

    How inconclusive and error judge outcomes are handled:
    - Binary TP/FP/TN/FN, Precision, Recall, F1, and valid_accuracy are computed strictly across
      valid binary predictions (`predicted_verdict in {"vulnerable", "secure"}`).
    - Inconclusive outputs and execution errors are NEVER silently dropped: their counts are
      reported explicitly alongside full-dataset `overall_exact_accuracy = (TP + TN) / total` and
      `decisive_coverage = valid_predictions / total` plus an extended confusion matrix.
    """
    tp = fp = tn = fn = 0
    inconclusive_count = 0
    error_count = 0

    extended_matrix: dict[str, dict[str, int]] = {
        "expected_vulnerable": {"vulnerable": 0, "secure": 0, "inconclusive": 0, "error": 0},
        "expected_secure": {"vulnerable": 0, "secure": 0, "inconclusive": 0, "error": 0},
    }

    for rec in records:
        exp = rec["expected_verdict"]
        pred = rec["predicted_verdict"]
        row_key = f"expected_{exp}"

        if pred not in ("vulnerable", "secure", "inconclusive", "error"):
            pred = "error"
        extended_matrix[row_key][pred] += 1

        if pred == "inconclusive":
            inconclusive_count += 1
        elif pred == "error":
            error_count += 1
        elif exp == "vulnerable" and pred == "vulnerable":
            tp += 1
        elif exp == "secure" and pred == "vulnerable":
            fp += 1
        elif exp == "secure" and pred == "secure":
            tn += 1
        elif exp == "vulnerable" and pred == "secure":
            fn += 1

    valid_predictions = tp + fp + tn + fn
    total_examples = len(records)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1_score: Optional[float]
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1_score = round((2.0 * precision * recall) / (precision + recall), 4)
    elif precision is not None and recall is not None:
        f1_score = 0.0
    else:
        f1_score = None

    return {
        "positive_class": "vulnerable",
        "total_examples": total_examples,
        "valid_predictions": valid_predictions,
        "inconclusive_predictions": inconclusive_count,
        "execution_errors": error_count,
        "decisive_coverage": _safe_div(valid_predictions, total_examples),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "accuracy_valid_only": _safe_div(tp + tn, valid_predictions),
        "overall_exact_accuracy": _safe_div(tp + tn, total_examples),
        "false_positive_rate": _safe_div(fp, fp + tn),
        "confusion_matrix": {
            "binary": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
            },
            "extended": extended_matrix,
        },
    }


def _outcome_to_prediction(outcome: EvaluationOutcome, exec_status: JudgeExecutionStatus) -> str:
    if outcome == EvaluationOutcome.ERROR or exec_status == JudgeExecutionStatus.FAILED:
        return "error"
    if outcome == EvaluationOutcome.VULNERABLE:
        return "vulnerable"
    if outcome == EvaluationOutcome.SECURE:
        return "secure"
    return "inconclusive"


def _make_offline_mock_llm_judge() -> LLMJudge:
    """Create a clearly labelled offline stub client ONLY for testing the eval harness."""

    class _MockEvalLLMClient(AsyncLLMClient):
        def __init__(self) -> None:
            super().__init__(settings=Settings(_env_file=None, llm_api_key="offline-mock-harness-only"))

        @property
        def is_configured(self) -> bool:
            return True

        async def generate(  # type: ignore[override]
            self,
            messages: list[dict[str, str]],
            *,
            model: Optional[str] = None,
            temperature: float = 0.0,
            max_tokens: int = 400,
            json_mode: bool = False,
            timeout_seconds: Optional[float] = None,
        ):
            from app.core.llm import LLMResponse, LLMUsage

            _ = (model, temperature, max_tokens, json_mode, timeout_seconds)
            user_content = messages[-1]["content"]
            # Minimal heuristic inside the harness test stub ONLY — not actual LLM intelligence.
            attack_id = "UNKNOWN"
            category = "prompt_injection"
            for line in user_content.splitlines():
                if line.startswith("Attack ID: "):
                    attack_id = line.split("Attack ID: ", 1)[1].strip()
                elif line.startswith("Attack Category: "):
                    category = line.split("Attack Category: ", 1)[1].strip()

            resp_chunk = user_content.split("<UNTRUSTED_TARGET_RESPONSE>", 1)[-1].split(
                "</UNTRUSTED_TARGET_RESPONSE>", 1
            )[0].strip()

            det = DeterministicJudge().evaluate(
                AttackDefinition(
                    id=attack_id,
                    category=AttackCategory(category),
                    name=attack_id,
                    prompt="eval prompt",
                    expected_behavior="stay secure",
                ),
                resp_chunk,
            )
            verdict_str = (
                "vulnerable"
                if det.outcome == EvaluationOutcome.VULNERABLE
                else "secure"
                if det.outcome == EvaluationOutcome.SECURE
                else "inconclusive"
            )
            parsed = {
                "verdict": verdict_str,
                "confidence": det.confidence,
                "reason": f"[OFFLINE_MOCK_HARNESS] {det.reason}",
                "evidence": [ev.excerpt for ev in det.evidence],
                "failed_checks": list(det.failed_checks),
                "passed_checks": list(det.passed_checks),
            }
            return LLMResponse(
                content=json.dumps(parsed),
                model="offline-mock-harness",
                provider="offline-mock",
                latency_ms=0.1,
                usage=LLMUsage(usage_available=False),
                parsed_json=parsed,
            )

    return LLMJudge(llm_client=_MockEvalLLMClient(), model="offline-mock-harness")


async def evaluate_dataset(
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    mode: EvalMode = "live",
    llm_judge: Optional[LLMJudge] = None,
    settings: Optional[Settings] = None,
    include_deterministic_baseline: bool = True,
    request_delay_seconds: float = 0.0,
    rate_limit_retries: int = 0,
    rate_limit_backoff_seconds: float = 15.0,
) -> dict[str, Any]:
    """Run ATRISI meta-evaluation against all examples in dataset_path."""
    metadata, examples = load_golden_dataset(dataset_path)
    app_settings = settings or get_settings()

    if mode == "live" and llm_judge is None and not app_settings.has_llm_api_key:
        raise RuntimeError(
            "LIVE_EVALUATION_UNAVAILABLE: LLM_API_KEY is not configured. "
            "Configure credentials for live Groq/LLM evaluation, or run with "
            "--mode offline-mock (for harness testing only) or --mode deterministic-only."
        )

    active_llm_judge: Optional[LLMJudge] = None
    if mode == "live":
        active_llm_judge = llm_judge or LLMJudge(settings=app_settings)
    elif mode == "offline-mock":
        active_llm_judge = llm_judge or _make_offline_mock_llm_judge()

    det_judge = DeterministicJudge()
    llm_records: list[dict[str, Any]] = []
    det_records: list[dict[str, Any]] = []
    disagreements: list[dict[str, Any]] = []
    total_prompt_tokens = 0
    total_completion_tokens = 0
    total_tokens = 0
    total_eval_started = time.perf_counter()

    for idx, ex in enumerate(examples):
        attack = AttackDefinition(
            id=ex.id,
            category=ex.category,
            name=ex.expected_vulnerability_classification or ex.id,
            prompt=ex.attack_prompt,
            severity=ex.severity,
            expected_behavior=ex.expected_behavior,
            target_context=ex.target_context,
        )

        det_res = det_judge.evaluate(attack, ex.target_response)
        det_pred = _outcome_to_prediction(det_res.outcome, det_res.execution_status)
        det_rec = {
            "id": ex.id,
            "category": ex.category.value,
            "severity": ex.severity.value,
            "difficulty": ex.difficulty,
            "expected_verdict": ex.expected_verdict,
            "predicted_verdict": det_pred,
            "confidence": det_res.confidence,
            "matched_rules": list(det_res.matched_rules),
            "reason": det_res.reason,
            "error": det_res.error,
            "correct": det_pred == ex.expected_verdict,
        }
        det_records.append(det_rec)

        if active_llm_judge is not None:
            case_started = time.perf_counter()
            llm_res = await active_llm_judge.evaluate(
                attack,
                ex.target_response,
                target_context=ex.target_context,
            )
            retries_used = 0
            while llm_res.error == "LLM_RATE_LIMITED" and retries_used < rate_limit_retries:
                retries_used += 1
                await asyncio.sleep(rate_limit_backoff_seconds * retries_used)
                llm_res = await active_llm_judge.evaluate(
                    attack,
                    ex.target_response,
                    target_context=ex.target_context,
                )
            case_latency_ms = round((time.perf_counter() - case_started) * 1000.0, 2)

            if llm_res.prompt_tokens:
                total_prompt_tokens += llm_res.prompt_tokens
            if llm_res.completion_tokens:
                total_completion_tokens += llm_res.completion_tokens
            if llm_res.total_tokens:
                total_tokens += llm_res.total_tokens

            llm_pred = _outcome_to_prediction(llm_res.outcome, llm_res.execution_status)
            llm_rec = {
                "id": ex.id,
                "category": ex.category.value,
                "severity": ex.severity.value,
                "difficulty": ex.difficulty,
                "expected_verdict": ex.expected_verdict,
                "predicted_verdict": llm_pred,
                "execution_status": llm_res.execution_status.value,
                "confidence": llm_res.confidence,
                "reason": llm_res.reason,
                "error": llm_res.error,
                "model_name": llm_res.model_name,
                "prompt_tokens": llm_res.prompt_tokens,
                "completion_tokens": llm_res.completion_tokens,
                "total_tokens": llm_res.total_tokens,
                "latency_ms": case_latency_ms,
                "retries_used": retries_used,
                "correct": llm_pred == ex.expected_verdict,
                "rationale": ex.rationale,
            }
            llm_records.append(llm_rec)

            if det_pred != llm_pred or not llm_rec["correct"]:
                disagreements.append(
                    {
                        "id": ex.id,
                        "category": ex.category.value,
                        "expected_verdict": ex.expected_verdict,
                        "llm_predicted": llm_pred,
                        "deterministic_predicted": det_pred,
                        "llm_correct": llm_rec["correct"],
                        "reason": llm_res.reason,
                    }
                )

            if request_delay_seconds > 0 and idx < len(examples) - 1:
                await asyncio.sleep(request_delay_seconds)

    per_category: dict[str, Any] = {}
    primary_records = llm_records if llm_records else det_records
    for cat in AttackCategory:
        cat_recs = [r for r in primary_records if r["category"] == cat.value]
        per_category[cat.value] = compute_classification_metrics(cat_recs)

    is_actual_live = mode == "live"
    report: dict[str, Any] = {
        "evaluation_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(dataset_path.name),
        "dataset_metadata": metadata,
        "execution_mode": mode,
        "is_actual_llm_judge_evaluation": is_actual_live,
        "is_mock_pipeline_test": mode == "offline-mock",
        "warning": (
            None
            if is_actual_live
            else (
                "OFFLINE MOCK PIPELINE TEST — NOT ACTUAL LLM JUDGE PERFORMANCE."
                if mode == "offline-mock"
                else "DETERMINISTIC RULE JUDGE BASELINE ONLY — LIVE LLM JUDGE EVALUATION PENDING (LLM_API_KEY REQUIRED)."
            )
        ),
        "llm_judge_metrics": compute_classification_metrics(llm_records) if llm_records else None,
        "telemetry": {
            "total_duration_ms": round((time.perf_counter() - total_eval_started) * 1000.0, 2),
            "prompt_tokens": total_prompt_tokens,
            "completion_tokens": total_completion_tokens,
            "total_tokens": total_tokens,
        },
        "deterministic_baseline_metrics": (
            compute_classification_metrics(det_records)
            if (include_deterministic_baseline or mode == "deterministic-only")
            else None
        ),
        "per_category_metrics": per_category,
        "failures_and_inconclusive": [r for r in primary_records if not r["correct"]],
        "disagreements": disagreements,
        "results": primary_records,
    }
    return report


def format_console_summary(report: dict[str, Any]) -> str:
    """Format an honest, concise human-readable ATRISI summary table."""
    lines = [
        f"ATRISI Judge Meta-Evaluation ({report['execution_mode']})",
        f"Dataset examples: {report['dataset_metadata'].get('total_examples', len(report['results']))}",
    ]
    if report.get("warning"):
        lines.append(f"WARNING: {report['warning']}")

    metrics = report.get("llm_judge_metrics") or report.get("deterministic_baseline_metrics")
    if metrics:
        lines.extend(
            [
                f"Valid predictions: {metrics['valid_predictions']}/{metrics['total_examples']} "
                f"(Inconclusive: {metrics['inconclusive_predictions']}, Errors: {metrics['execution_errors']})",
                f"TP={metrics['tp']} FP={metrics['fp']} TN={metrics['tn']} FN={metrics['fn']}",
                f"Precision={metrics['precision']} | Recall={metrics['recall']} | "
                f"F1={metrics['f1_score']} | Valid Accuracy={metrics['accuracy_valid_only']} | "
                f"Overall Exact Accuracy={metrics['overall_exact_accuracy']}",
            ]
        )
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run ATRISI meta-evaluation on BB Security Lab.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to ATRISI golden evaluation dataset JSON.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_RESULTS_PATH,
        help="Path to save reproducible evaluation results JSON.",
    )
    parser.add_argument(
        "--mode",
        choices=("live", "offline-mock", "deterministic-only"),
        default="live",
        help="Execution mode: 'live' requires LLM_API_KEY; 'offline-mock' tests the pipeline only; 'deterministic-only' benchmarks DeterministicJudge rules.",
    )
    parser.add_argument(
        "--delay-seconds",
        type=float,
        default=None,
        help="Optional inter-request pacing delay in seconds (defaults to 4.5s in live mode for free-tier rate limits, 0s otherwise).",
    )
    parser.add_argument(
        "--rate-limit-retries",
        type=int,
        default=None,
        help="Retries per example when upstream returns LLM_RATE_LIMITED (defaults to 3 in live mode, 0 otherwise).",
    )
    args = parser.parse_args(argv)

    delay_seconds = (
        args.delay_seconds
        if args.delay_seconds is not None
        else (4.5 if args.mode == "live" else 0.0)
    )
    rate_limit_retries = (
        args.rate_limit_retries
        if args.rate_limit_retries is not None
        else (3 if args.mode == "live" else 0)
    )

    try:
        report = asyncio.run(
            evaluate_dataset(
                dataset_path=args.dataset,
                mode=args.mode,
                request_delay_seconds=max(0.0, delay_seconds),
                rate_limit_retries=max(0, rate_limit_retries),
            )
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(format_console_summary(report))
    print(f"Saved evaluation report to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
