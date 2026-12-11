"""Static & runtime container entrypoint verification tests for Dockerfile, .dockerignore, and compose.yaml."""

import ast
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE_PATH = PROJECT_ROOT / "Dockerfile"
DOCKERIGNORE_PATH = PROJECT_ROOT / ".dockerignore"
COMPOSE_PATH = PROJECT_ROOT / "compose.yaml"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_dockerfile_security_healthcheck_and_single_worker_config() -> None:
    """Dockerfile uses multi-stage python:3.12-slim, non-root user, single-worker exec, and stdlib healthcheck."""
    assert DOCKERFILE_PATH.is_file()
    content = DOCKERFILE_PATH.read_text(encoding="utf-8")

    # Multi-stage 3.12-slim build cleanly configured
    assert "FROM python:3.12-slim AS builder" in content
    assert "FROM python:3.12-slim AS runtime" in content
    assert "PYTHONDONTWRITEBYTECODE=1" in content
    assert "PYTHONUNBUFFERED=1" in content
    assert 'APP_ENV="production"' in content

    # Non-root security, /app group ownership before o-rwx chmod, and no secret copying
    assert 'PYTHONPATH="/app"' in content
    assert "chown -R root:bbuser /opt/venv /app" in content
    assert "USER bbuser" in content
    assert "COPY .env" not in content
    assert "COPY . ." not in content
    assert "apt-get install" not in content

    # Single-worker Uvicorn via exec for PID 1 SIGTERM handling and configurable PORT
    assert "exec uvicorn app.main:app" in content
    assert "--workers 1" in content
    assert "--timeout-graceful-shutdown 15" in content
    assert "PORT" in content
    assert "EXPOSE 8000" in content

    # Healthcheck command uses valid Python stdlib urllib without external curl
    hc_match = re.search(r'CMD\s+\["python",\s*"-c",\s*"([^"]+)"\]', content)
    assert hc_match is not None
    hc_code = hc_match.group(1)
    ast.parse(hc_code)
    assert "/api/health" in hc_code


def test_dockerignore_and_compose_hardening() -> None:
    """Verify .dockerignore strips secrets/caches and compose.yaml applies strict least-privilege defaults."""
    assert DOCKERIGNORE_PATH.is_file()
    ignore_lines = {
        line.strip()
        for line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required_ignore in (".env", ".env.*", ".venv/", "__pycache__/", ".pytest_cache/", ".git/", "tests/", "evals/"):
        assert required_ignore in ignore_lines, f"{required_ignore} missing from .dockerignore"
    assert "app/" not in ignore_lines
    assert "requirements.txt" not in ignore_lines

    assert COMPOSE_PATH.is_file()
    compose = COMPOSE_PATH.read_text(encoding="utf-8")
    assert "dockerfile: Dockerfile" in compose
    assert "127.0.0.1:${BB_HOST_PORT:-8000}:${PORT:-8000}" in compose
    assert "no-new-privileges:true" in compose
    assert "- ALL" in compose
    assert "read_only: true" in compose
    assert "stop_grace_period: 20s" in compose
    assert "gsk_" not in compose


def test_container_entrypoint_healthcheck_endpoints_and_graceful_shutdown() -> None:
    """Spawn the exact container CMD with custom PORT/production env, run HEALTHCHECK, API/SSE/export flow, and SIGTERM."""
    port = _free_port()
    env = os.environ.copy()
    env.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "APP_ENV": "production",
            "LLM_API_KEY": "",
            "HOST": "127.0.0.1",
            "PORT": str(port),
        }
    )

    # Exact Uvicorn command structure used by Dockerfile CMD
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
            "--timeout-graceful-shutdown",
            "15",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    base_url = f"http://127.0.0.1:{port}"
    try:
        # 1. Wait for startup
        ready = False
        for _ in range(50):
            try:
                r = httpx.get(f"{base_url}/api/health", timeout=1.0)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, f"Server failed to become ready on port {port}"

        # 2. Execute the exact Python snippet from Dockerfile HEALTHCHECK
        hc_match = re.search(
            r'CMD\s+\["python",\s*"-c",\s*"([^"]+)"\]',
            DOCKERFILE_PATH.read_text(encoding="utf-8"),
        )
        assert hc_match is not None
        hc_res = subprocess.run(
            [sys.executable, "-c", hc_match.group(1)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert hc_res.returncode == 0, hc_res.stderr

        # 3. Verify health, frontend, fonts, API, scan, SSE, patch, verify, pytest export
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            health = client.get("/api/health").json()
            assert health["status"] == "ok"
            assert health["environment"] == "production"
            assert health["llm_configured"] is False

            assert client.get("/").status_code == 200
            assert client.get("/static/css/styles.css").status_code == 200
            assert client.get("/static/fonts/manrope-latin-400.woff2").status_code == 200
            assert len(client.get("/api/targets").json()) == 4

            created = client.post(
                "/api/scans",
                json={
                    "target": {"mode": "demo_shopease", "name": "ShopEase Container Smoke"},
                    "attack_ids": ["ATK-PI-01", "ATK-SE-01"],
                    "enable_llm_judge": False,
                },
            )
            assert created.status_code == 202
            scan_id = created.json()["scan_id"]

            for _ in range(60):
                st = client.get(f"/api/scans/{scan_id}").json()
                if st["status"] == "completed":
                    break
                time.sleep(0.05)
            assert st["status"] == "completed"
            assert st["vulnerable_count"] == 2

            sse = client.get(f"/api/scans/{scan_id}/events")
            assert sse.status_code == 200
            assert "event: scan_completed" in sse.text

            patch_res = client.post(f"/api/scans/{scan_id}/patch", json={"use_llm": False})
            assert patch_res.status_code == 201
            patch_id = patch_res.json()["patch_id"]

            verif_res = client.post(
                f"/api/patches/{patch_id}/verify",
                json={"apply_guardrails": True, "enable_llm_judge": False},
            )
            assert verif_res.status_code == 200
            assert verif_res.json()["resolved_vulnerabilities"] == 2

            export_res = client.get(f"/api/scans/{scan_id}/export/pytest")
            assert export_res.status_code == 200
            assert "def test_security_atk_pi_01" in export_res.text

        # 4. Graceful SIGTERM shutdown verification (Uvicorn completes FastAPI lifespan, then propagates SIGTERM)
        proc.terminate()
        _, stderr_text = proc.communicate(timeout=15)
        assert proc.returncode in (0, -signal.SIGTERM), (
            f"Expected clean graceful shutdown exit (0 or -SIGTERM), got {proc.returncode}"
        )
        assert "Application shutdown complete." in stderr_text
        assert "Finished server process" in stderr_text
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
