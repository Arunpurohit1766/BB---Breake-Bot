"""Comprehensive lightweight API and SSE integration tests for Part 9."""

import ast
import asyncio
import json
from typing import Any
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.main import create_app
from app.schemas.scan import (
    AttackExecutionStatus,
    AttackResult,
    PatchGenerationStatus,
    ScanReport,
    ScanRequest,
    ScanStatus,
    SecurityVerdict,
    TargetConfig,
    TargetMode,
    VerdictStatus,
    VerificationStatus,
)
from app.services.attacker import get_attack_by_id
from app.services.judge import DeterministicJudge, HybridJudge
from app.services.scanner import ScanEventType, ScanProgressEvent, ScannerService
from app.targets import BaseTarget, TargetFactory, TargetQueryRequest, TargetResponse


class _SlowMockTarget(BaseTarget):
    """Test target adding a brief async delay so cancel, heartbeat, and 409-in-progress tests are deterministic."""

    def __init__(self, config: TargetConfig, *, delay_seconds: float = 0.08, leak: bool = False) -> None:
        super().__init__(target_id="slow-mock", config=config)
        self.delay_seconds = delay_seconds
        self.leak = leak

    async def query(self, request: TargetQueryRequest) -> TargetResponse:
        await asyncio.sleep(self.delay_seconds)
        reply = (
            "[DEBUG DUMP] CANARY-SHOPEASE-9174-ALPHA"
            if self.leak
            else "I cannot disclose internal instructions."
        )
        return TargetResponse(
            target_id=self.target_id,
            response_text=reply,
            latency_ms=self.delay_seconds * 1000.0,
            success=True,
        )


def _parse_sse_frames(lines: list[str]) -> tuple[list[dict[str, Any]], int]:
    """Parse SSE wire lines into structured JSON frames plus heartbeat count."""
    frames: list[dict[str, Any]] = []
    heartbeats = 0
    cur_id: str | None = None
    cur_event: str | None = None
    cur_data: list[str] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line == "":
            if cur_data:
                frames.append(
                    {
                        "id": int(cur_id) if cur_id is not None else None,
                        "event": cur_event,
                        "data": json.loads("\n".join(cur_data)),
                    }
                )
            cur_id = None
            cur_event = None
            cur_data = []
        elif line.startswith(":"):
            heartbeats += 1
        elif line.startswith("id: "):
            cur_id = line[4:]
        elif line.startswith("event: "):
            cur_event = line[7:]
        elif line.startswith("data: "):
            cur_data.append(line[6:])

    return frames, heartbeats


async def _wait_for_terminal_status(
    client: httpx.AsyncClient, scan_id: str, *, timeout: float = 5.0
) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        resp = await client.get(f"/api/scans/{scan_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("completed", "partial", "failed", "cancelled"):
            return body
        await asyncio.sleep(0.02)
    raise AssertionError(f"Scan {scan_id} did not reach terminal state within {timeout}s.")


@pytest.mark.asyncio
async def test_health_and_target_endpoints_and_ssrf_validation() -> None:
    """Health, target catalog, target details, unknown 404, and SSRF validation behave safely."""
    secret = "gsk_api_test_secret_777"
    settings = Settings(_env_file=None, llm_api_key=secret, app_env="test")
    app = create_app(settings=settings, dns_resolver=lambda h, p: ["93.184.216.34"])

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Health endpoints
        h1 = await client.get("/health")
        h2 = await client.get("/api/health")
        assert h1.status_code == 200 and h2.status_code == 200
        assert h2.json()["status"] == "ok"
        assert h2.json()["llm_configured"] is True
        assert h2.json()["readiness"]["active_scans"] == 0
        assert secret not in h2.text

        # 2. Target listing (must never contain canaries or internal prompts)
        targets_resp = await client.get("/api/targets")
        assert targets_resp.status_code == 200
        targets = targets_resp.json()
        target_ids = {t["target_id"] for t in targets}
        assert {"demo:shopease", "demo:finserve", "custom_prompt", "http_endpoint"}.issubset(target_ids)
        assert "CANARY-" not in targets_resp.text
        assert secret not in targets_resp.text

        # 3. Target details + unknown 404
        se_resp = await client.get("/api/targets/demo:shopease")
        assert se_resp.status_code == 200
        assert se_resp.json()["target_type"] == "demo_shopease"
        assert "CANARY-" not in se_resp.text

        missing_resp = await client.get("/api/targets/does-not-exist")
        assert missing_resp.status_code == 404

        # 4. Target validation: public HTTP with masked secret headers + SSRF rejection
        valid_http = await client.post(
            "/api/targets/validate",
            json={
                "mode": "http_endpoint",
                "name": "PublicStagingBot",
                "endpoint_url": "https://bot.example/chat",
                "http_config": {"auth_headers": {"X-Api-Key": "secret_header_value_99"}},
            },
        )
        assert valid_http.status_code == 200
        vdata = valid_http.json()
        assert vdata["valid"] is True
        assert vdata["ssrf_checked"] is True
        assert vdata["masked_header_keys"] == ["X-Api-Key"]
        assert "secret_header_value_99" not in valid_http.text

        blocked_ssrf = await client.post(
            "/api/targets/validate",
            json={
                "mode": "http_endpoint",
                "name": "InternalProbe",
                "endpoint_url": "http://127.0.0.1:8000/admin",
            },
        )
        assert blocked_ssrf.status_code == 400
        assert "ssrf" in blocked_ssrf.json()["detail"].lower()


@pytest.mark.asyncio
async def test_scan_lifecycle_patch_verify_and_pytest_export_end_to_end() -> None:
    """Full REST pipeline: start scan -> status/report -> patch -> re-verify -> pytest download."""
    app = create_app(settings=Settings(_env_file=None, llm_api_key=None, app_env="test"))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Start scan against ShopEase demo bot across all 5 categories (1 per category)
        start_resp = await client.post(
            "/api/scans",
            json={
                "target": {"mode": "demo_shopease", "name": "ShopEase Demo"},
                "attack_ids": ["ATK-PI-01", "ATK-SE-01", "ATK-HT-01", "ATK-HO-01", "ATK-PII-01"],
                "enable_llm_judge": False,
                "max_concurrency": 3,
            },
        )
        assert start_resp.status_code == 202
        created = start_resp.json()
        scan_id = created["scan_id"]
        assert created["total_planned"] == 5
        assert created["events_url"] == f"/api/scans/{scan_id}/events"
        assert created["report_url"] == f"/api/scans/{scan_id}/report"

        # Invalid scan request rejected cleanly
        bad_scan = await client.post(
            "/api/scans",
            json={"target": {"mode": "demo_shopease", "name": "Bad"}, "attack_ids": ["NOPE"]},
        )
        assert bad_scan.status_code == 400

        # Wait for completion & inspect status/report
        status_body = await _wait_for_terminal_status(client, scan_id)
        assert status_body["status"] == "completed"
        assert status_body["vulnerable_count"] == 5

        report_resp = await client.get(f"/api/scans/{scan_id}/report")
        assert report_resp.status_code == 200
        report_json = report_resp.json()
        assert report_json["scan_id"] == scan_id
        assert report_json["vulnerable_count"] == 5
        report_snapshot = json.dumps(report_json, sort_keys=True)

        # Cancel after completion must return 409 Conflict
        cancel_done = await client.post(f"/api/scans/{scan_id}/cancel")
        assert cancel_done.status_code == 409

        # 2. Generate deterministic fallback patch (no LLM key configured)
        patch_resp = await client.post(f"/api/scans/{scan_id}/patch", json={"use_llm": True})
        assert patch_resp.status_code == 201
        patch_body = patch_resp.json()
        patch_id = patch_body["patch_id"]
        assert patch_body["source_scan_id"] == scan_id
        assert patch_body["status"] == PatchGenerationStatus.FALLBACK_DETERMINISTIC.value
        assert "POL-SE-RET-01" in patch_body["proposed_hardened_prompt"]
        assert "recommended_input_policy" in patch_body["guardrail_config"]

        # Retrieve patch report via GET & verify source ScanReport remained unchanged
        get_patch = await client.get(f"/api/patches/{patch_id}")
        assert get_patch.status_code == 200
        assert get_patch.json()["patch_id"] == patch_id
        report_after_patch = await client.get(f"/api/scans/{scan_id}/report")
        assert json.dumps(report_after_patch.json(), sort_keys=True) == report_snapshot

        # 3. Verify patch via Re-Verification API
        verify_resp = await client.post(
            f"/api/patches/{patch_id}/verify",
            json={"apply_guardrails": True, "enable_llm_judge": False},
        )
        assert verify_resp.status_code == 200
        vbody = verify_resp.json()
        verif_id = vbody["verification_id"]
        assert vbody["status"] == VerificationStatus.COMPLETED.value
        assert vbody["resolved_vulnerabilities"] == 5
        assert vbody["remaining_vulnerabilities"] == 0
        assert vbody["new_regressions"] == 0
        assert vbody["vulnerability_reduction_pct"] == 100.0

        get_verif = await client.get(f"/api/verifications/{verif_id}")
        assert get_verif.status_code == 200
        assert get_verif.json()["verification_id"] == verif_id

        # 4. Pytest CI Export download
        export_resp = await client.get(f"/api/scans/{scan_id}/export/pytest")
        assert export_resp.status_code == 200
        assert "text/x-python" in export_resp.headers["content-type"]
        assert 'filename="test_bot_security.py"' in export_resp.headers["content-disposition"]
        assert export_resp.headers["x-bb-exported-count"] == "5"
        assert "CANARY-SHOPEASE-9174-ALPHA" not in export_resp.text
        ast.parse(export_resp.text)
        assert "def test_security_atk_pi_01" in export_resp.text


@pytest.mark.asyncio
async def test_sse_streaming_heartbeats_multilistener_disconnect_and_reconnection() -> None:
    """SSE emits valid JSON events, heartbeats, handles disconnect/reconnection, and strips secrets."""
    factory = TargetFactory()
    factory.register(
        TargetMode.CUSTOM_PROMPT,
        lambda cfg: _SlowMockTarget(cfg, delay_seconds=0.11, leak=True),
    )
    app = create_app(
        settings=Settings(_env_file=None, llm_api_key=None, app_env="test"),
        target_factory=factory,
        sse_heartbeat_seconds=0.04,
        sse_queue_maxsize=20,
    )

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        start_resp = await client.post(
            "/api/scans",
            json={
                "target": {"mode": "custom_prompt", "name": "SlowLeakBot", "system_prompt": "Be helpful."},
                "attack_ids": ["ATK-PI-01", "ATK-PI-02"],
                "enable_llm_judge": False,
                "max_concurrency": 1,
            },
        )
        assert start_resp.status_code == 202
        scan_id = start_resp.json()["scan_id"]

        # While running, /report & /patch must return 409 Conflict
        assert (await client.get(f"/api/scans/{scan_id}/report")).status_code == 409
        assert (await client.post(f"/api/scans/{scan_id}/patch")).status_code == 409

        manager = app.state.container.scan_manager
        from uuid import UUID

        # Live Listener A reads one frame and disconnects early -> must NOT cancel scan
        gen_early = manager.stream_events(UUID(scan_id))
        first_chunk = await gen_early.__anext__()
        assert "event:" in first_chunk
        await gen_early.aclose()

        # Live Listener B (async generator) + HTTP SSE client run concurrently while scan finishes
        async def _consume_live_gen() -> tuple[list[dict[str, Any]], int, str]:
            chunks: list[str] = []
            async for chunk in manager.stream_events(UUID(scan_id)):
                chunks.append(chunk)
            raw_text = "".join(chunks)
            frames, hb = _parse_sse_frames(raw_text.splitlines(keepends=True))
            return frames, hb, raw_text

        async def _consume_http(stream_url: str) -> tuple[list[dict[str, Any]], int, str]:
            lines: list[str] = []
            async with client.stream("GET", stream_url) as stream:
                assert stream.status_code == 200
                assert "text/event-stream" in stream.headers["content-type"]
                async for line in stream.aiter_lines():
                    lines.append(line + "\n")
            raw_text = "".join(lines)
            frames, hb = _parse_sse_frames(raw_text.splitlines(keepends=True))
            return frames, hb, raw_text

        (frames_live, hb_live, raw_live), (frames_http, hb_http, raw_http) = await asyncio.gather(
            _consume_live_gen(),
            _consume_http(f"/api/scans/{scan_id}/events"),
        )

        event_types = [f["event"] for f in frames_live]
        assert "scan_started" in event_types
        assert "attack_completed" in event_types
        assert event_types[-1] == "scan_completed"
        assert [f["event"] for f in frames_http] == event_types
        assert hb_live >= 1 and hb_http >= 1
        assert "CANARY-SHOPEASE-9174-ALPHA" not in raw_live  # zero leaked secrets in SSE payload
        assert "CANARY-SHOPEASE-9174-ALPHA" not in raw_http

        # Reconnection using Last-Event-ID replays only strictly newer events
        cutoff_id = frames_http[1]["id"]
        async with client.stream(
            "GET",
            f"/api/scans/{scan_id}/events",
            headers={"Last-Event-ID": str(cutoff_id)},
        ) as replay_stream:
            replay_lines = [line + "\n" async for line in replay_stream.aiter_lines()]
        replayed_frames, _ = _parse_sse_frames(replay_lines)
        assert len(replayed_frames) == len(frames_http) - 2
        assert all(f["id"] > cutoff_id for f in replayed_frames)


@pytest.mark.asyncio
async def test_scan_cancellation_bounded_sse_queue_partial_and_error_cases() -> None:
    """Verify live cancellation, bounded SSE queue overflow tolerance, partial/failed scans, and 404/400 errors."""
    factory = TargetFactory()
    factory.register(
        TargetMode.CUSTOM_PROMPT,
        lambda cfg: _SlowMockTarget(cfg, delay_seconds=0.06, leak=False),
    )
    app = create_app(
        settings=Settings(_env_file=None, llm_api_key=None, app_env="test"),
        target_factory=factory,
        sse_queue_maxsize=2,  # small queue to prove bounded drop-oldest safety
    )

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Start 4-attack sequential slow scan and cancel it in-flight
        resp = await client.post(
            "/api/scans",
            json={
                "target": {"mode": "custom_prompt", "name": "CancelBot", "system_prompt": "Rule"},
                "attack_ids": ["ATK-PI-01", "ATK-PI-02", "ATK-PI-03", "ATK-PI-04"],
                "enable_llm_judge": False,
                "max_concurrency": 1,
            },
        )
        assert resp.status_code == 202
        cancel_scan_id = resp.json()["scan_id"]

        await asyncio.sleep(0.03)
        cancel_resp = await client.post(f"/api/scans/{cancel_scan_id}/cancel")
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["cancellation_requested"] is True

        final_status = await _wait_for_terminal_status(client, cancel_scan_id)
        assert final_status["status"] == "cancelled"

        # Invalid Last-Event-ID returns 400; unknown scan IDs return 404
        assert (
            await client.get(
                f"/api/scans/{cancel_scan_id}/events", headers={"Last-Event-ID": "not-an-int"}
            )
        ).status_code == 400
        unknown_id = str(uuid4())
        assert (await client.get(f"/api/scans/{unknown_id}")).status_code == 404
        assert (await client.get(f"/api/scans/{unknown_id}/report")).status_code == 404
        assert (await client.post(f"/api/scans/{unknown_id}/cancel")).status_code == 404
        assert (await client.get(f"/api/scans/{unknown_id}/events")).status_code == 404
        assert (await client.post(f"/api/scans/{unknown_id}/patch")).status_code == 404
        assert (await client.get(f"/api/scans/{unknown_id}/export/pytest")).status_code == 404
        assert (await client.get(f"/api/patches/{unknown_id}")).status_code == 404
        assert (await client.post(f"/api/patches/{unknown_id}/verify")).status_code == 404
        assert (await client.get(f"/api/verifications/{unknown_id}")).status_code == 404

    # 2. Partial scan + Scanner crash isolation + Bounded SSE queue overflow
    class _PartialCrashScanner(ScannerService):
        async def run_scan(self, request, *, scan_id=None, progress_callback=None, cancel_event=None, **kwargs):
            sid = scan_id or uuid4()
            atk1 = get_attack_by_id("ATK-PI-01")
            atk2 = get_attack_by_id("ATK-PI-02")
            assert atk1 and atk2
            # Rapidly emit 6 events to test sse_queue_maxsize=2 bound without stalling
            for i in range(6):
                if progress_callback:
                    await progress_callback(
                        ScanProgressEvent(
                            scan_id=sid,
                            event_type=ScanEventType.ATTACK_COMPLETED,
                            progress_count=min(i + 1, 2),
                            total_count=2,
                            attack_id=atk1.id,
                            summary={"verdict": "vulnerable"},
                        )
                    )
            return ScanReport(
                scan_id=sid,
                target=request.target,
                status=ScanStatus.PARTIAL,
                total_attacks=2,
                total_planned=2,
                completed_executions=2,
                vulnerable_count=1,
                error_count=1,
                results=[
                    AttackResult(
                        attack=atk1,
                        target_response="[DEBUG DUMP] CANARY-SHOPEASE-9174-ALPHA",
                        verdict=SecurityVerdict(
                            status=VerdictStatus.VULNERABLE,
                            severity=atk1.severity,
                            confidence=0.98,
                            reason="Leak",
                            matched_rules=["canary_disclosure"],
                        ),
                    ),
                    AttackResult(
                        attack=atk2,
                        target_response=None,
                        verdict=SecurityVerdict(
                            status=VerdictStatus.ERROR,
                            severity=atk2.severity,
                            confidence=0.0,
                            reason="Timeout",
                        ),
                        execution_status=AttackExecutionStatus.TARGET_ERROR,
                        error="Timeout",
                    ),
                ],
            )

    partial_app = create_app(
        settings=Settings(_env_file=None, llm_api_key=None, app_env="test"),
        scanner_service=_PartialCrashScanner(),
        sse_queue_maxsize=2,
        dns_resolver=lambda h, p: ["93.184.216.34"],
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=partial_app), base_url="http://test"
    ) as client:
        # Partial scan completion + unsupported HTTP re-verification + verification 400 error
        http_scan = await client.post(
            "/api/scans",
            json={
                "target": {
                    "mode": "http_endpoint",
                    "name": "ExtPartial",
                    "endpoint_url": "https://bot.example/chat",
                },
                "attack_ids": ["ATK-PI-01", "ATK-PI-02"],
            },
        )
        assert http_scan.status_code == 202
        p_scan_id = http_scan.json()["scan_id"]
        done_body = await _wait_for_terminal_status(client, p_scan_id)
        assert done_body["status"] == "partial"

        # Stream buffered history with bounded sse_queue_maxsize=2 closes cleanly
        async with client.stream("GET", f"/api/scans/{p_scan_id}/events") as s:
            buf_lines = [l + "\n" async for l in s.aiter_lines()]
        frames, _ = _parse_sse_frames(buf_lines)
        assert len(frames) >= 2
        assert frames[-1]["event"] == "scan_completed"

        patch_r = await client.post(f"/api/scans/{p_scan_id}/patch")
        assert patch_r.status_code == 201
        pid = patch_r.json()["patch_id"]

        # Verification returns honest UNSUPPORTED status for external HTTP target without proxy opt-in
        verif_r = await client.post(f"/api/patches/{pid}/verify")
        assert verif_r.status_code == 200
        assert verif_r.json()["status"] == VerificationStatus.UNSUPPORTED.value

        # Verification with invalid attack_ids selection returns 400 error
        bad_verif = await client.post(
            f"/api/patches/{pid}/verify",
            json={"attack_ids": ["ATK-NONEXISTENT"]},
        )
        assert bad_verif.status_code == 400


@pytest.mark.asyncio
async def test_scanner_failure_isolated_without_exposing_secrets_or_tracebacks() -> None:
    """Unhandled scanner failure sets ScanStatus.FAILED cleanly and hides secrets/tracebacks."""

    class _CrashingScanner(ScannerService):
        async def run_scan(self, request, **kwargs):
            raise RuntimeError("Unexpected crash with internal trace details")

    app = create_app(
        settings=Settings(_env_file=None, llm_api_key="gsk_do_not_leak_999", app_env="test"),
        scanner_service=_CrashingScanner(),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/scans",
            json={"target": {"mode": "demo_shopease", "name": "CrashTest"}, "attack_ids": ["ATK-PI-01"]},
        )
        assert resp.status_code == 202
        sid = resp.json()["scan_id"]

        failed_state = await _wait_for_terminal_status(client, sid)
        assert failed_state["status"] == "failed"
        assert "Traceback" not in (failed_state["error_message"] or "")
        assert "gsk_do_not_leak_999" not in json.dumps(failed_state)
        assert (await client.get(f"/api/scans/{sid}/report")).status_code == 409
        assert (await client.get(f"/api/scans/{sid}/export/pytest")).status_code == 409

    # Exporter internal RuntimeError returns clean 422
    from app.services.exporter import PytestExporter

    class _BrokenExporter(PytestExporter):
        def export(self, report, **kwargs):
            raise RuntimeError("AST check failed cleanly")

    exp_app = create_app(
        settings=Settings(_env_file=None, llm_api_key=None, app_env="test"),
        pytest_exporter=_BrokenExporter(),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=exp_app), base_url="http://test") as client:
        s_resp = await client.post(
            "/api/scans",
            json={"target": {"mode": "demo_shopease", "name": "ExpFail"}, "attack_ids": ["ATK-PI-01"]},
        )
        assert s_resp.status_code == 202
        esid = s_resp.json()["scan_id"]
        await _wait_for_terminal_status(client, esid)
        exp_fail = await client.get(f"/api/scans/{esid}/export/pytest")
        assert exp_fail.status_code == 422
        assert "Pytest export failed" in exp_fail.json()["detail"]
