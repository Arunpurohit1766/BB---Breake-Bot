"""Integration tests for FastAPI startup and /health endpoint."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app, create_app


def test_default_app_starts_and_health_returns_200() -> None:
    """Default FastAPI app starts cleanly and /health returns HTTP 200."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert "app" in payload
    assert "environment" in payload
    assert "version" in payload
    assert isinstance(payload["llm_configured"], bool)


def test_health_reports_configured_state_without_exposing_key() -> None:
    """Configured settings reflect llm_configured=True without exposing the secret."""
    secret = "gsk_health_secret_abc"
    custom_settings = Settings(_env_file=None, llm_api_key=secret, app_env="test")
    custom_app = create_app(settings=custom_settings)

    with TestClient(custom_app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["llm_configured"] is True
    assert data["environment"] == "test"
    assert secret not in response.text
