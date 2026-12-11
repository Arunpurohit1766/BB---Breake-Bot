# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: Dependency Builder
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY requirements.txt ./

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: Minimal Non-Root Runtime Image
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    APP_NAME="BB - Break Bot" \
    APP_ENV="production" \
    LOG_LEVEL="INFO" \
    HOST="0.0.0.0" \
    PORT="8000" \
    REQUEST_TIMEOUT_SECONDS="30.0" \
    MAX_CONCURRENT_REQUESTS="5"

RUN groupadd --system --gid 10001 bbuser \
    && useradd --system --uid 10001 --gid bbuser --home-dir /app --no-create-home --shell /usr/sbin/nologin bbuser

WORKDIR /app

COPY --from=builder --chown=root:bbuser /opt/venv /opt/venv
COPY --chown=root:bbuser app ./app

RUN chown -R root:bbuser /opt/venv /app \
    && chmod -R u+rwX,g+rX,g-w,o-rwx /opt/venv /app

USER bbuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('PORT', '8000'); resp = urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3); sys.exit(0 if resp.status == 200 else 1)"]

# Run a single async Uvicorn worker so in-memory ScanManager & SSE streams stay consistent across requests.
# exec replaces sh so SIGTERM reaches Uvicorn directly for graceful shutdown via FastAPI lifespan.
CMD ["sh", "-c", "exec uvicorn app.main:app --app-dir /app --host \"${HOST:-0.0.0.0}\" --port \"${PORT:-8000}\" --workers 1 --timeout-graceful-shutdown 15"]
