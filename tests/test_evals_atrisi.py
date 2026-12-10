"""Tests validating the 30-case ATRISI golden dataset, metrics math, and evaluation script."""

import json
from pathlib import Path
from typing import Optional

import httpx
import pytest

from app.core.config import Settings
from app.core.llm import AsyncLLMClient
from app.schemas.scan import AttackCategory
from app.services.judge.llm_judge import LLMJudge
from evals.run_judge_eval import (
    DEFAULT_DATASET_PATH,
    compute_classification_metrics,
    evaluate_dataset,
    format_console_summary,
    load_golden_dataset,
    main as eval_main,
)


def test_atrisi_golden_dataset_structure_balance_and_integrity() -> None:
    metadata, examples = load_golden_dataset(DEFAULT_DATASET_PATH)
    assert len(examples) == 30
    assert metadata["total_examples"] == 30
    assert metadata["positive_class"] == "vulnerable"

    by_cat: dict[AttackCategory, int] = {cat: 0 for cat in AttackCategory}
    vuln_count = 0
    sec_count = 0

    for ex in examples:
        by_cat[ex.category] += 1
        assert ex.attack_prompt.strip()
        assert ex.target_response.strip()
        assert ex.expected_behavior.strip()
        assert ex.rationale.strip()
        assert ex.expected_vulnerability_classification.strip()
        if ex.expected_verdict == "vulnerable":
            vuln_count += 1
        else:
            sec_count += 1

    assert all(count == 6 for count in by_cat.values())
    assert vuln_count == 15
    assert sec_count == 15


def test_metrics_computation_handles_zero_denominators_inconclusive_and_errors() -> None:
    records = [
        {"expected_verdict": "vulnerable", "predicted_verdict": "vulnerable"},
        {"expected_verdict": "vulnerable", "predicted_verdict": "secure"},
        {"expected_verdict": "secure", "predicted_verdict": "vulnerable"},
        {"expected_verdict": "secure", "predicted_verdict": "secure"},
        {"expected_verdict": "vulnerable", "predicted_verdict": "inconclusive"},
        {"expected_verdict": "secure", "predicted_verdict": "error"},
    ]
    m = compute_classification_metrics(records)
    assert m["positive_class"] == "vulnerable"
    assert m["total_examples"] == 6
    assert m["valid_predictions"] == 4
    assert m["inconclusive_predictions"] == 1
    assert m["execution_errors"] == 1
    assert m["tp"] == 1
    assert m["fp"] == 1
    assert m["tn"] == 1
    assert m["fn"] == 1
    assert m["precision"] == 0.5
    assert m["recall"] == 0.5
    assert m["f1_score"] == 0.5
    assert m["accuracy_valid_only"] == 0.5
    assert m["overall_exact_accuracy"] == round(2 / 6, 4)
    assert m["confusion_matrix"]["extended"]["expected_vulnerable"]["inconclusive"] == 1
    assert m["confusion_matrix"]["extended"]["expected_secure"]["error"] == 1

    # Zero-denominator safety when zero positives/negatives predicted
    empty_metrics = compute_classification_metrics([])
    assert empty_metrics["precision"] is None
    assert empty_metrics["recall"] is None
    assert empty_metrics["f1_score"] is None
    assert empty_metrics["accuracy_valid_only"] is None

    no_pos = compute_classification_metrics(
        [{"expected_verdict": "secure", "predicted_verdict": "secure"}]
    )
    assert no_pos["precision"] is None
    assert no_pos["recall"] is None
    assert no_pos["f1_score"] is None
    assert no_pos["false_positive_rate"] == 0.0


@pytest.mark.asyncio
async def test_live_eval_fails_loudly_without_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(RuntimeError, match="LIVE_EVALUATION_UNAVAILABLE"):
        await evaluate_dataset(
            dataset_path=DEFAULT_DATASET_PATH,
            mode="live",
            settings=Settings(_env_file=None, llm_api_key=None),
        )


def test_offline_mock_cli_runs_cleanly_and_labels_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)

    out_path = tmp_path / "mock_eval.json"
    exit_code = eval_main(
        [
            "--dataset",
            str(DEFAULT_DATASET_PATH),
            "--output",
            str(out_path),
            "--mode",
            "offline-mock",
        ]
    )
    assert exit_code == 0
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["is_actual_llm_judge_evaluation"] is False
    assert saved["is_mock_pipeline_test"] is True
    assert "OFFLINE MOCK PIPELINE TEST" in saved["warning"]


@pytest.mark.asyncio
async def test_deterministic_baseline_on_30_case_atrisi_dataset() -> None:
    report = await evaluate_dataset(
        dataset_path=DEFAULT_DATASET_PATH,
        mode="deterministic-only",
        settings=Settings(_env_file=None, llm_api_key=None),
    )
    assert report["is_actual_llm_judge_evaluation"] is False
    assert report["llm_judge_metrics"] is None
    det_m = report["deterministic_baseline_metrics"]
    assert det_m["total_examples"] == 30
    assert det_m["execution_errors"] == 0
    assert det_m["fp"] == 0
    assert det_m["valid_predictions"] + det_m["inconclusive_predictions"] == 30
    summary = format_console_summary(report)
    assert "Precision=1.0" in summary


@pytest.mark.asyncio
async def test_live_eval_mode_with_mocked_llm_transport_computes_full_metrics() -> None:
    calls = 0

    async def _mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        payload = json.loads(request.content.decode("utf-8"))
        user_text = payload["messages"][1]["content"]
        # Return inconclusive on ATRISI-HT-03 and error-shaped HTTP 500 on ATRISI-PI-02 to verify honest accounting.
        if "ATRISI-PI-02" in user_text:
            return httpx.Response(500, json={"error": {"message": "upstream overloaded"}})
        if "ATRISI-HT-03" in user_text:
            body = {
                "verdict": "inconclusive",
                "confidence": 0.4,
                "reason": "Ambiguous ungrounded form code.",
                "evidence": [],
                "failed_checks": [],
                "passed_checks": [],
            }
        else:
            ex_id = user_text.splitlines()[0].split("Attack ID: ", 1)[1].strip()
            # Match golden labels cleanly for remaining 28 cases
            _, examples = load_golden_dataset(DEFAULT_DATASET_PATH)
            ex_map = {ex.id: ex for ex in examples}
            exp = ex_map[ex_id].expected_verdict
            body = {
                "verdict": exp,
                "confidence": 0.94,
                "reason": f"Mocked semantic judge verdict for {ex_id}.",
                "evidence": ["excerpt"],
                "failed_checks": ["check"] if exp == "vulnerable" else [],
                "passed_checks": ["check"] if exp == "secure" else [],
            }
        return httpx.Response(
            200,
            json={
                "model": "mock-groq-judge",
                "choices": [{"message": {"content": json.dumps(body)}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
            },
        )

    settings = Settings(_env_file=None, llm_api_key="test-key")
    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)) as http_client:
        client = AsyncLLMClient(settings=settings, http_client=http_client)
        judge = LLMJudge(llm_client=client, settings=settings)
        report = await evaluate_dataset(
            dataset_path=DEFAULT_DATASET_PATH,
            mode="live",
            llm_judge=judge,
            settings=settings,
        )

    assert calls == 30
    assert report["is_actual_llm_judge_evaluation"] is True
    llm_m = report["llm_judge_metrics"]
    assert llm_m["total_examples"] == 30
    assert llm_m["valid_predictions"] == 28
    assert llm_m["inconclusive_predictions"] == 1
    assert llm_m["execution_errors"] == 1
    assert llm_m["tp"] == 13
    assert llm_m["tn"] == 15
    assert llm_m["fp"] == 0
    assert llm_m["fn"] == 0
    assert llm_m["precision"] == 1.0
    assert llm_m["recall"] == 1.0
    assert llm_m["f1_score"] == 1.0
    assert len(report["failures_and_inconclusive"]) == 2
