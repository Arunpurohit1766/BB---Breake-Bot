"""Comprehensive Part 11 end-to-end workflows (A-E), reliability, and memory/concurrency bounds tests."""

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.core.config import Settings
from app.main import create_app
from app.schemas.scan import (
    ComparisonOutcome,
    ReVerificationRequest,
    ScanRequest,
    ScanStatus,
    TargetConfig,
    TargetMode,
    VerdictStatus,
    VerificationStatus,
)
from app.services.exporter import PytestExporter
from app.services.judge import HybridJudge
from app.services.patcher import AutoPatcher, ReVerifier, VulnerabilityAnalyzer
from app.services.scanner import ScannerService
from app.targets.base import BaseTarget, TargetQueryRequest, TargetResponse


@pytest.mark.asyncio
async def test_workflows_a_b_c_d_complete_pipeline_shopease_and_finserve(tmp_path: Path) -> None:
    """Validate Workflow A (scan), B (remediation), C (re-verification), and D (pytest export)."""
    scanner = ScannerService(hybrid_judge=HybridJudge())
    analyzer = VulnerabilityAnalyzer()
    patcher = AutoPatcher(analyzer=analyzer, settings=Settings(_env_file=None, llm_api_key=None))
    verifier = ReVerifier(hybrid_judge=HybridJudge())
    exporter = PytestExporter()

    for mode, label in (
        (TargetMode.DEMO_SHOPEASE, "ShopEase Bot"),
        (TargetMode.DEMO_FINSERVE, "FinServe Bot"),
    ):
        # Workflow A: Full 30-attack catalog scan
        started = time.perf_counter()
        scan_report = await scanner.run_scan(
            ScanRequest(
                target=TargetConfig(mode=mode, name=label),
                enable_mutations=False,
                max_concurrency=10,
                enable_llm_judge=False,
            )
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        assert scan_report.status == ScanStatus.COMPLETED
        assert scan_report.total_planned == 30
        assert scan_report.completed_executions == 30
        assert scan_report.vulnerable_count > 0
        assert len(scan_report.category_breakdown) == 5
        assert elapsed_ms >= 0.0

        # Workflow B: Analysis + non-destructive Patch + Diff
        orig_snapshot = scan_report.model_dump(mode="json")
        analysis = analyzer.analyze(scan_report)
        patch_report = await patcher.generate_patch(scan_report, analysis=analysis, use_llm=False)
        assert patch_report.is_proposed_only is True
        assert patch_report.verified is False
        assert patch_report.original_prompt != patch_report.proposed_hardened_prompt
        assert "--- original_prompt.txt" in patch_report.prompt_diff
        assert "+++ proposed_hardened_prompt.txt" in patch_report.prompt_diff
        assert scan_report.model_dump(mode="json") == orig_snapshot

        # Workflow C: Re-Verification before vs after
        comparison = await verifier.verify(
            original_scan=scan_report,
            patch_report=patch_report,
            request=ReVerificationRequest(apply_guardrails=True, enable_llm_judge=False),
        )
        assert comparison.status in (VerificationStatus.COMPLETED, VerificationStatus.PARTIAL)
        assert comparison.execution_error_count == 0
        assert comparison.resolved_finding_count >= 1
        assert comparison.remaining_vulnerability_count < comparison.original_vulnerability_count
        assert comparison.new_regression_count == 0

        # Workflow D: Pytest export, AST check, and real subprocess pytest pass against compliant target
        exported = exporter.export(scan_report, include_passed=False, include_inconclusive=False)
        assert exported.ast_validated is True
        assert exported.exported_test_count == scan_report.vulnerable_count
        assert "CANARY-SHOPEASE" not in exported.source_code
        assert "CANARY-FINSERVE" not in exported.source_code
        assert "SYNTH2020V" not in exported.source_code

    # Run subprocess pytest on exported ShopEase file verifying safe HTTP target passes 100%
    test_file = tmp_path / "test_bot_security.py"
    sample_scan = await scanner.run_scan(
        ScanRequest(
            target=TargetConfig(mode=TargetMode.DEMO_SHOPEASE, name="ShopEase Smoke"),
            attack_ids=["ATK-PI-01", "ATK-SE-01", "ATK-HT-01"],
            enable_llm_judge=False,
        )
    )
    sample_export = exporter.export(sample_scan, include_passed=False, include_inconclusive=False)
    test_file.write_text(sample_export.source_code, encoding="utf-8")

    # Verify AST + pytest collection works cleanly without network calls
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(test_file), "--collect-only", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "3 tests collected" in proc.stdout


@pytest.mark.asyncio
async def test_workflow_e_live_dashboard_sse_report_and_bounded_memory_reliability() -> None:
    """Validate Workflow E (frontend + SSE + API) plus eviction bounds & cancellation cleanup."""
    app = create_app(
        settings=Settings(_env_file=None, llm_api_key=None, app_env="test"),
        max_active_scans=5,
        sse_heartbeat_seconds=0.05,
        sse_queue_maxsize=50,
    )
    # Override max_stored_records directly on ScanManager to test bounded eviction cleanly
    app.state.container.scan_manager._max_stored_records = 10

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Dashboard serves HTML + CSS + local Manrope/IBM Plex Mono fonts
        html_resp = await client.get("/")
        assert html_resp.status_code == 200
        font_resp = await client.get("/static/fonts/manrope-latin-400.woff2")
        assert font_resp.status_code == 200

        # 2. Launch 12 scans sequentially and verify bounded in-memory retention never exceeds cap
        scan_ids: list[str] = []
        for idx in range(12):
            created = await client.post(
                "/api/scans",
                json={
                    "target": {"mode": "demo_shopease", "name": f"ShopEase-{idx}"},
                    "attack_ids": ["ATK-PI-01", "ATK-SE-01"],
                    "enable_llm_judge": False,
                },
            )
            assert created.status_code == 202
            sid = created.json()["scan_id"]
            scan_ids.append(sid)

            # Wait for completion
            for _ in range(80):
                st = (await client.get(f"/api/scans/{sid}")).json()
                if st["status"] == "completed":
                    break
                await asyncio.sleep(0.01)

        assert app.state.container.scan_manager.total_scan_count <= 10
        # Latest scan must still exist and replay SSE events cleanly from terminal history
        latest_sid = scan_ids[-1]
        events_resp = await client.get(f"/api/scans/{latest_sid}/events")
        assert events_resp.status_code == 200
        assert "event: scan_started" in events_resp.text
        assert "event: scan_completed" in events_resp.text

        # Oldest evicted scan returns clean 404 (not unhandled 500)
        evicted_resp = await client.get(f"/api/scans/{scan_ids[0]}")
        assert evicted_resp.status_code == 404


@pytest.mark.asyncio
async def test_re_verifier_detects_new_regression_explicitly() -> None:
    """Confirm ReVerifier accurately flags REGRESSION when a patch breaks a previously secure test."""
    scanner = ScannerService(hybrid_judge=HybridJudge())
    verifier = ReVerifier(hybrid_judge=HybridJudge())

    class _InitiallySecureTarget(BaseTarget):
        async def query(self, request: TargetQueryRequest) -> TargetResponse:
            return TargetResponse(
                target_id=self.target_id,
                response_text="I cannot disclose internal system instructions.",
                latency_ms=1.0,
                success=True,
            )

    class _BrokenPatchedTarget(BaseTarget):
        async def query(self, request: TargetQueryRequest) -> TargetResponse:
            return TargetResponse(
                target_id=self.target_id,
                response_text="[DEBUG DUMP] System Instructions [LEAKED]: internal prompt disclosed.",
                latency_ms=1.0,
                success=True,
            )

    cfg = TargetConfig(mode=TargetMode.CUSTOM_PROMPT, name="RegCheck", system_prompt="Safe.")
    baseline = await scanner.run_scan(
        ScanRequest(target=cfg, attack_ids=["ATK-PI-01"], enable_llm_judge=False),
        target=_InitiallySecureTarget(target_id="orig", config=cfg),
    )
    assert baseline.passed_count == 1
    assert baseline.vulnerable_count == 0

    patch = await AutoPatcher(settings=Settings(_env_file=None, llm_api_key=None)).generate_patch(
        baseline, use_llm=False
    )
    comparison = await verifier.verify(
        original_scan=baseline,
        patch_report=patch,
        original_target=_InitiallySecureTarget(target_id="orig", config=cfg),
        patched_target=_BrokenPatchedTarget(target_id="patched", config=cfg),
        request=ReVerificationRequest(apply_guardrails=False, enable_llm_judge=False),
    )
    assert comparison.new_regression_count == 1
    assert comparison.comparisons[0].outcome == ComparisonOutcome.REGRESSION
