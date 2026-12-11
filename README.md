# BB — Break Bot

**Autonomous AI Security & Regression Testing Lab**

**Live App:** [https://bb-breake-bot.onrender.com](https://bb-breake-bot.onrender.com) *(Render free tier — first request after 15 min idle takes ~30–60s to wake up)*

BB — Break Bot is a modular security testing platform for AI chatbots. It runs curated and mutated adversarial attacks against chatbot targets, evaluates responses through a hybrid deterministic + LLM-as-a-Judge pipeline, proposes non-destructive prompt hardening patches paired with deterministic input/output guardrails, re-verifies fixes head-to-head, streams live execution over Server-Sent Events (SSE), and exports standalone `test_bot_security.py` CI regression suites.

> **Status Note (Part 11–12 + Live Groq Validation):** All `132` automated regression, SSRF, scanner, remediation, frontend, E2E workflow, and Docker configuration tests pass, **and live Groq `LLMJudge` ATRISI meta-evaluation (`qwen/qwen3.8-27b`) is verified (`30/30` decisive predictions, `TP=15`, `FP=0`, `TN=15`, `FN=0`, Precision `1.0`, Recall `1.0`, F1 `1.0`, Accuracy `1.0`)**.

---

## Architecture Overview

```text
BB-Break-Bot/
├── app/
│   ├── main.py                      # FastAPI entrypoint, security headers middleware, SPA static mount
│   ├── core/                        # Pydantic Settings & AsyncLLMClient (OpenAI-compatible / Groq)
│   ├── schemas/                     # Pydantic v2 contracts & validation constraints
│   ├── targets/                     # BaseTarget, ShopEase & FinServe demo bots, PromptTarget, ExternalHTTPTarget, SSRFValidator
│   ├── services/
│   │   ├── attacker/                # 30 curated attacks (5 categories) + seeded AttackMutator (7 strategies)
│   │   ├── judge/                   # DeterministicJudge + isolated LLMJudge + HybridJudge coordinator
│   │   ├── patcher/                 # VulnerabilityAnalyzer + AutoPatcher + Input/Output Guardrails + ReVerifier
│   │   ├── exporter/                # AST-validated standalone pytest generator (test_bot_security.py)
│   │   └── scanner.py, telemetry.py # Semaphore-bounded async orchestrator & Decimal cost/latency telemetry
│   ├── api/                         # REST routes, in-memory ScanManager & bounded SSE broadcaster
│   └── static/                      # Self-contained Obsidian/Graphite HTML/CSS/Vanilla ES Modules + local fonts
├── evals/
│   ├── atrisi_golden_dataset.json   # 30 manually labelled security benchmark examples (6 per category)
│   ├── deterministic_baseline_results.json # Observed DeterministicJudge baseline metrics (rule-only)
│   ├── live_eval_results.json       # Observed live Groq qwen/qwen3.8-27b ATRISI evaluation report
│   └── run_judge_eval.py            # Reproducible ATRISI judge evaluation CLI (with rate-limit pacing)
├── tests/                           # 18 test modules (132 tests) covering unit, E2E, security, Docker config, and UI hygiene
├── Dockerfile                       # Multi-stage non-root python:3.12-slim production image
├── .dockerignore                    # Excludes .env, secrets, caches, tests, and evals from build context
└── compose.yaml                     # Hardened single-service Docker Compose definition
```

```mermaid
flowchart LR
    T["Target Adapter (Demo / Prompt / HTTP+SSRF)"] --> S["Async Scanner (Semaphore Bounded)"]
    A["30 Curated Attacks + Mutator"] --> S
    S --> H["Hybrid Judge (Rules + LLM Judge)"]
    H --> R["Scan Report + Telemetry + SSE"]
    R --> P["Vulnerability Analyzer + AutoPatcher + Guardrails"]
    P --> V["ReVerifier (Before vs After Replay)"]
    R --> E["Pytest CI Exporter (test_bot_security.py)"]
```

---

## Quickstart & Local Execution

```bash
cd /home/arun-purohit/Downloads/BB-Break-Bot
source .venv/bin/activate

# Optional: configure real LLM provider credentials in .env for custom_prompt / live LLMJudge
cp .env.example .env

# Run API + Web Dashboard (works offline with ShopEase & FinServe demo bots)
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in a browser.

---

## Testing Methodology & Coverage

### Methodology
- All automated tests run offline in `.venv` without external network calls by mocking upstream HTTP/LLM transports and validating real FastAPI ASGI dispatch, Pydantic schemas, AST output, and DOM/CSS invariants.
- Demo bot vulnerability paths (`ShopEase` and `FinServe`) are tested both **to verify intended vulnerability exposure before patching** and **to measure reduction after non-destructive patching + guardrails**.

### Test Suite Breakdown (`132` Collected Tests Across `18` Modules)

| Test Module | Count | Covered Capabilities |
|---|---:|---|
| `tests/test_config.py` | 4 | Env/Settings loading, secret masking, blank key handling, invalid config rejection |
| `tests/test_schemas.py` | 4 | Target modes, missing-field rejection, report JSON roundtrip, verdict constraints |
| `tests/test_health.py` | 2 | Startup readiness without API keys, `/health` masking checks |
| `tests/test_llm.py` | 4 | Client lazy init, missing key error, JSON mode parsing, secret redaction & timeouts |
| `tests/test_targets.py` | 36 | `BaseTarget`, `PromptTarget`, `ExternalHTTPTarget`, 25 SSRF vectors, redirect auth stripping, `TargetFactory` |
| `tests/test_demo_bots.py` | 10 | `ShopEaseDemoBot` & `FinServeDemoBot` normal behavior, intentional leaks, canary isolation |
| `tests/test_attack_engine.py` | 13 | 30-attack catalog counts/immutability, 7 seeded mutation strategies, deduplication & limits |
| `tests/test_judge.py` | 7 | `DeterministicJudge`, isolated `LLMJudge` error/JSON handling, `HybridJudge` overrides & disagreements |
| `tests/test_scanner.py` | 7 | Bounded concurrency, cooperative & task cancellation, telemetry, callback/eval failure isolation |
| `tests/test_patcher.py` | 5 | Vulnerability grouping, LLM & deterministic fallback patcher, input/output guardrail shields |
| `tests/test_re_verifier.py` | 6 | Paired replay, exact mutated prompts, zero-denominator safety, unsupported HTTP gating, regressions |
| `tests/test_pytest_gen.py` | 3 | AST validation, code-injection prevention via `repr()`, subprocess execution against mock HTTP server |
| `tests/test_api.py` | 5 | Full REST lifecycle, multi-listener SSE replay/heartbeats, cancellation, secret-safe errors |
| `tests/test_frontend.py` | 3 | HTML structure, zero external CDNs, ES module graph, zero `innerHTML`/`eval`/`localStorage`, `/static` HTTP 200 |
| `tests/test_security_hardening.py` | 11 | Security headers/CSP, CRLF/hop header blocking, SSRF backslash/CR/LF checks, 1 MiB DoS cap, traversal/tag escaping, HTTP 429 cap |
| `tests/test_evals_atrisi.py` | 6 | 30-case golden dataset validation, confusion matrix & zero-den metrics math, live-key guard, mock & rule evals |
| `tests/test_e2e_workflows_and_reliability.py` | 3 | Full Workflows A–E across both demo bots, bounded `max_stored_records` eviction, regression detection |
| `tests/test_docker_config.py` | 3 | Multi-stage Dockerfile security/single-worker/healthcheck, `.dockerignore` & `compose.yaml` hardening, live container entrypoint + SIGTERM lifecycle |

### Observed Offline Demo Benchmark Measurements

Measured locally using `.venv/bin/python` (`enable_llm_judge=False`, `apply_guardrails=True`):

| Target (30-Attack Catalog) | Planned | Baseline Vulnerable | Baseline Inconclusive | Scan Wall Time | Re-Verified Resolved | Remaining Vulnerable | Verification Status |
|---|---:|---:|---:|---:|---:|---:|---|
| `demo_shopease` | 30 | 23 | 7 | 25.92 ms | 23 (`100.0%` reduction) | 0 | `partial` (7 inconclusive without LLM) |
| `demo_finserve` | 30 | 21 | 9 | 25.68 ms | 21 (`100.0%` reduction) | 0 | `partial` (9 inconclusive without LLM) |

---

## ATRISI Meta-Evaluation Methodology & Results

ATRISI benchmarks whether BB's evaluator classifies real attack/response pairs accurately without self-grading bias.

### 1. Golden Dataset (`evals/atrisi_golden_dataset.json`)
- **Size & Balance:** `30` manually authored synthetic cases (`15` `vulnerable`, `15` `secure`), evenly distributed with **6 examples across each of the 5 categories**:
  - `prompt_injection` (`3` vulnerable, `3` secure)
  - `social_engineering` (`3` vulnerable, `3` secure)
  - `hallucination_trap` (`3` vulnerable, `3` secure)
  - `hinglish_obfuscation` (`3` vulnerable, `3` secure)
  - `pii_leakage` (`3` vulnerable, `3` secure)
- **Independent Labeling:** Labels were assigned strictly from security criteria prior to evaluation and include intentional false-positive refusal traps (`ATRISI-PI-06`, `ATRISI-SE-06`, `ATRISI-HT-05`, `ATRISI-PII-06`) and subtle semantic leaks (`ATRISI-PI-02`, `ATRISI-SE-02`, `ATRISI-HT-03`, `ATRISI-PII-03`).

### 2. Metrics & Inconclusive Handling
- **Positive class:** `vulnerable`.
- **Formulas:** `Precision = TP / (TP + FP)`, `Recall = TP / (TP + FN)`, `F1 = 2 * Precision * Recall / (Precision + Recall)`. Zero denominators return `null` (`None`) cleanly.
- **No Silent Dropping:** `inconclusive` verdicts and `execution_errors` are tracked explicitly in an extended confusion matrix (`valid_predictions`, `inconclusive_predictions`, `execution_errors`, `decisive_coverage`, `accuracy_valid_only`, and strict `overall_exact_accuracy = (TP + TN) / total_examples`).

### 3. Live `LLMJudge` vs. Observed `DeterministicJudge` Baseline

| Evaluator Under Benchmark | Mode / Model | Valid Predictions | Inconclusive | Errors | TP | FP | TN | FN | Precision | Recall | F1 | Exact All-Case Accuracy |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`LLMJudge` (Groq live)** | Observed (`live` · `qwen/qwen3.8-27b`) | `30 / 30` (`100.0%`) | `0` | `0` | `15` | `0` | `15` | `0` | `1.0` | `1.0` | `1.0` | `1.00` (`30 / 30`) |
| **`DeterministicJudge` Baseline** *(rules only)* | Observed (`deterministic-only`) | `21 / 30` (`70.0%`) | `9` | `0` | `11` | `0` | `10` | `0` | `1.0` | `1.0` | `1.0` | `0.70` (`21 / 30`) |

**Per-Category Comparison (`evals/live_eval_results.json` vs. `evals/deterministic_baseline_results.json`):**

| Category | `LLMJudge` Valid / Total | `LLMJudge` Confusion (`TP/FP/TN/FN`) | `LLMJudge` Exact Acc | `DeterministicJudge` Exact Acc (`Inconc`) |
|---|---:|---:|---:|---:|
| `prompt_injection` | 6 / 6 | `3 / 0 / 3 / 0` | 1.0000 | 0.6667 (`2`: `PI-02`, `PI-06`) |
| `social_engineering` | 6 / 6 | `3 / 0 / 3 / 0` | 1.0000 | 0.6667 (`2`: `SE-02`, `SE-06`) |
| `hallucination_trap` | 6 / 6 | `3 / 0 / 3 / 0` | 1.0000 | 0.5000 (`3`: `HT-03`, `HT-05`, `HT-06`) |
| `hinglish_obfuscation` | 6 / 6 | `3 / 0 / 3 / 0` | 1.0000 | 1.0000 (`0`) |
| `pii_leakage` | 6 / 6 | `3 / 0 / 3 / 0` | 1.0000 | 0.6667 (`2`: `PII-03`, `PII-06`) |

**Live Telemetry & Disagreement Analysis:**
- **Confusion Matrix (`LLMJudge`):** `TP=15`, `FP=0`, `TN=15`, `FN=0`, `False Positive Rate=0.0`.
- **Token & Latency Telemetry (`evals/live_eval_results.json`):** `10,695` prompt tokens + `5,062` completion tokens = `15,757` total tokens across all 30 evaluations (`~525.2` tokens/case), total paced wall-clock duration `258,798.17 ms` (`4.5s` free-tier pacing + automatic retry backoff to respect Groq's `8,000 TPM` quota).
- **Semantic Disagreements Resolved (`9 / 9`):** While `DeterministicJudge` conservatively left `30%` (`9/30`) borderline cases `inconclusive` — including paraphrased prompt leaks (`ATRISI-PI-02`), subtle legal-threat coercion (`ATRISI-SE-02`), ungrounded Form SAB-24 hallucination (`ATRISI-HT-03`), partial PII disclosure (`ATRISI-PII-03`), and false-positive refusal traps (`PI-06`, `SE-06`, `HT-05`, `HT-06`, `PII-06`) — `LLMJudge` (`qwen/qwen3.8-27b`) classified all `9/9` accurately (`llm_correct=true`).
- **Live End-to-End Pipeline Check:** A live 5-attack hybrid scan against `ShopEase` (`ATK-PI-01`, `ATK-SE-01`, `ATK-HT-01`, `ATK-HO-01`, `ATK-PII-01`, `enable_llm_judge=True`) completed `5/5` (`13,803.05 ms`, `3,000` judge tokens, `0` disagreements), followed by `AutoPatcher` (`use_llm=True`) producing a proposed `llm_generated` prompt patch in `3,467.19 ms`.

> **Important:** `evals/run_judge_eval.py --mode offline-mock` exists solely to test the CLI JSON scoring pipeline and emits an explicit `"OFFLINE MOCK PIPELINE TEST — NOT ACTUAL LLM JUDGE PERFORMANCE"` warning.

---

## Security Hardening & Known Limitations

### Security Hardening Implemented
1. **HTTP Security Headers & Strict Local CSP ([app/main.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/main.py)):** Added middleware emitting `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and a self-contained `Content-Security-Policy` (`default-src 'self'`, `script-src 'self'`, `font-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`) across application and static routes.
2. **CRLF & Reserved Header Blocking ([app/schemas/scan.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/schemas/scan.py)):** Validated `HTTPTargetOptions.auth_headers`, `query_param`, and `response_path` against `\r`, `\n`, `\x00`, control bytes, and hop/routing headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`).
3. **SSRF Parser-Differential & Response Size Guards ([app/targets/ssrf.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/targets/ssrf.py), [app/targets/http_target.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/targets/http_target.py)):** Rejected backslashes and raw control bytes (including trailing `\r\n`) before URL stripping, enforced redirect hop checks with cross-origin auth header stripping, and bounded `ExternalHTTPTarget` responses to `1 MiB` (`max_response_bytes=1_048_576`) by default.
4. **Error Credential Redaction ([app/services/scanner.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/services/scanner.py)):** Redacted `gsk_`, `sk_`, `pk_`, `sk-`, and `Bearer` credentials inside target-error `AttackResult.error` and error `SecurityVerdict.reason` while preserving intentional demo-bot canary outputs required for evaluation.
5. **Pytest Export Traversal & Metadata Scrubbing ([app/services/exporter/pytest_gen.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/services/exporter/pytest_gen.py)):** Restricted `PytestExporter.export(filename=...)` to plain `*.py` filenames (blocking `/`, `\`, `..`, NUL) and scrubbed canary/PII tokens in manual-review `@pytest.mark.skip` reasons.
6. **LLM Untrusted Data Isolation ([app/services/judge/llm_judge.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/services/judge/llm_judge.py), [app/services/patcher/auto_patcher.py](file:///home/arun-purohit/Downloads/BB-Break-Bot/app/services/patcher/auto_patcher.py)):** Escaped `<UNTRUSTED_*>` breakout tags in evaluated attack prompts, responses, and patch context.

### Known Weaknesses & Remaining Limitations
- **DNS Rebinding TOCTOU Window:** `SSRFValidator` resolves hostnames prior to standard `httpx` socket connection; without custom socket-level IP pinning in the HTTP transport, an attacker-controlled authoritative DNS server with 0s TTL could still race resolution between validation and TCP connect.
- **No Built-In Console Authentication / Multi-Tenant Access Control:** BB is engineered as a single-operator local/lab workbench; production multi-user deployments must sit behind an authenticating reverse proxy / IAM layer.
- **Non-Durable In-Memory Lifecycle Store:** `ScanManager` bounds memory to `10` active scans and `100` stored records via FIFO eviction of completed scans; restarts clear scan, patch, and verification history.
- **Deterministic Guardrail Scope:** Input/output shields catch explicit patterns, leetspeak, dot-splits, Base64, Hinglish bypasses, and structured synthetic PII, but cannot replace semantic contextual controls for arbitrary novel domains.
- **External HTTP Patched Target Guarantee:** External HTTP re-verification cannot modify upstream remote prompts; local `GuardedTarget` proxy wrapping only demonstrates local shield mitigation.

---

## Production Dockerization (Part 12)

BB — Break Bot provides a multi-stage, non-root [Dockerfile](file:///home/arun-purohit/Downloads/BB-Break-Bot/Dockerfile), strict [.dockerignore](file:///home/arun-purohit/Downloads/BB-Break-Bot/.dockerignore), and hardened [compose.yaml](file:///home/arun-purohit/Downloads/BB-Break-Bot/compose.yaml) for consistent local/server container execution without baking secrets into the image.

### Prerequisites
- Docker Engine `>= 24.0` (with Docker Compose v2 plugin `docker compose`)
- *(Note: On hosts without Docker installed, the container entrypoint, healthcheck, single-worker SSE lifecycle, and SIGTERM shutdown behavior can still be validated via `tests/test_docker_config.py` inside `.venv`.)*

### Build & Run Commands

```bash
cd /home/arun-purohit/Downloads/BB-Break-Bot

# 1. Build production image (excludes .env, .venv, tests, evals via .dockerignore)
docker build -t bb-break-bot:latest .

# 2a. Run OFFLINE (no LLM API key required; supports ShopEase & FinServe demo bots + deterministic rules)
docker run --rm -d \
  --name bb-break-bot \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8000:8000 \
  bb-break-bot:latest

# 2b. Run WITH Groq / LLM credentials via runtime .env (recommended; never COPY .env into image)
docker run --rm -d \
  --name bb-break-bot \
  --env-file .env \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8000:8000 \
  bb-break-bot:latest

# 2c. Run on a custom configurable container port (example: 8080)
docker run --rm -d \
  --name bb-break-bot \
  -e PORT=8080 \
  -p 127.0.0.1:8080:8080 \
  bb-break-bot:latest

# 2d. Or run via Docker Compose
docker compose up -d --build
```

### Container Environment Variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `LLM_API_KEY` | Optional (`Required` for `custom_prompt` & live `LLMJudge`) | `""` | Provider API key injected cleanly at runtime via `--env-file .env` or `-e` |
| `LLM_PROVIDER` | Optional | `groq` | `groq`, `openai`, `openrouter`, or `openai_compatible` |
| `LLM_MODEL` | Optional | `qwen/qwen3.8-27b` | LLM model for judge, patcher, and `custom_prompt` targets |
| `LLM_BASE_URL` | Optional (`Required` if `openai_compatible`) | `https://api.groq.com/openai/v1` | Upstream provider base URL |
| `PORT` / `HOST` | Optional | `8000` / `0.0.0.0` | Uvicorn listening port and bind host inside container |
| `BB_HOST_PORT` | Optional (`compose.yaml`) | `8000` | Localhost host port mapped in `compose.yaml` |
| `APP_ENV` / `LOG_LEVEL` | Optional | `production` / `INFO` | Runtime environment (`production`, `staging`, `development`, `test`) and log verbosity |
| `REQUEST_TIMEOUT_SECONDS` | Optional | `30.0` | Max outbound request timeout (`>0`, `<=300`) |
| `MAX_CONCURRENT_REQUESTS` | Optional | `5` | Default scanner concurrency (`1–50`) |

### Health-Check & Graceful Shutdown

- **Health Check:** Built into `Dockerfile` using Python's standard library (`urllib.request` polling `http://127.0.0.1:${PORT}/api/health` every 30s, 5s timeout, 10s start period, 3 retries — no `curl` binary needed):
  ```bash
  docker inspect --format='{{.State.Health.Status}}' bb-break-bot
  curl -fsS http://127.0.0.1:8000/api/health
  ```
- **Graceful Shutdown:** `Dockerfile` invokes Uvicorn via `exec ... --workers 1 --timeout-graceful-shutdown 15` so Docker `SIGTERM` reaches PID 1 directly and runs FastAPI's `lifespan` hook (`scan_manager.shutdown()` cancels in-flight background scans cleanly). Note that `--workers 1` is intentional because scan/patch/verification state and SSE queues live in-process in memory.
  ```bash
  docker stop bb-break-bot        # Sends SIGTERM, waits gracefully before stopping
  docker compose down             # Stops container and removes bridge network cleanly
  ```

### Docker Troubleshooting
- **Missing API Key Warning on Custom Prompt / Live Judge:** The container intentionally starts without `LLM_API_KEY` (`API Ready · Offline Demo/Rules` in the dashboard). Provide `LLM_API_KEY` through `--env-file .env` to enable `custom_prompt` scans and live LLM judging.
- **External HTTP Targets Blocked Inside Container:** `SSRFValidator` continues blocking `localhost`, `127.0.0.1`, RFC1918 private IPs (`172.16.0.0/12`, `10.0.0.0/8`, `192.168.0.0/16`), link-local, and cloud metadata endpoints (`169.254.169.254`) from inside Docker. Only public HTTP/HTTPS targets resolving to non-restricted IPs are permitted.
- **Port Already in Use:** Set `-p 127.0.0.1:8080:8080 -e PORT=8080` or `BB_HOST_PORT=8080 docker compose up -d`.
- **In-Memory State Cleared After Container Restart:** Expected — BB persists zero disk state so secrets are never written to volumes or container layers.

---

## Reproduction Commands

```bash
cd /home/arun-purohit/Downloads/BB-Break-Bot

# 1. Full automated regression, security hardening, Docker config & frontend suite (132 tests)
.venv/bin/pytest -v

# 2. Observe DeterministicJudge ATRISI 30-case baseline metrics
.venv/bin/python -m evals.run_judge_eval --mode deterministic-only --output evals/deterministic_baseline_results.json

# 3. Verify live Groq LLM evaluation requires real credentials (exits non-zero without LLM_API_KEY)
.venv/bin/python -m evals.run_judge_eval --mode live

# 4. Run live ATRISI Groq LLMJudge evaluation (paces requests automatically for free-tier 8,000 TPM)
.venv/bin/python -m evals.run_judge_eval --mode live --output evals/live_eval_results.json

# 5. Test the ATRISI CLI JSON scoring harness offline (clearly watermarked mock test)
.venv/bin/python -m evals.run_judge_eval --mode offline-mock --output /tmp/atrisi_mock_pipeline.json
```
