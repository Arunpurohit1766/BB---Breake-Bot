"""Unit tests for Target Adapter Architecture, PromptTarget, HTTPTarget, SSRF & Factory."""

import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.core.llm import AsyncLLMClient
from app.schemas.scan import HTTPTargetOptions, TargetConfig, TargetMode
from app.targets import (
    BaseTarget,
    ExternalHTTPTarget,
    PromptTarget,
    SSRFValidationError,
    SSRFValidator,
    TargetFactory,
    TargetQueryRequest,
    TargetResponse,
    UnsupportedTargetError,
    create_default_target_factory,
)


def _public_dns_resolver(hostname: str, _port: int) -> list[str]:
    """Deterministic offline DNS stub mapping test hostnames safely."""
    mapping = {
        "safe.example": ["93.184.216.34"],
        "bot.example": ["93.184.216.35"],
        "evil-local.example": ["127.0.0.1"],
        "split-dns.example": ["93.184.216.34", "10.0.0.5"],
        "meta.example": ["169.254.169.254"],
    }
    if hostname in mapping:
        return mapping[hostname]
    raise SSRFValidationError(f"Unmapped offline test host '{hostname}'.")


# ---------------------------------------------------------------------------
# Base Interface Tests
# ---------------------------------------------------------------------------


def test_base_target_cannot_be_instantiated_directly() -> None:
    """BaseTarget enforces abstract query() implementation."""
    cfg = TargetConfig(mode=TargetMode.DEMO_SHOPEASE)
    with pytest.raises(TypeError):
        BaseTarget("t-1", cfg)  # type: ignore[abstract]


@pytest.mark.asyncio
async def test_concrete_base_target_ask_and_error_response() -> None:
    """Concrete BaseTarget subclass returns standardized TargetResponse via ask()."""

    class EchoTarget(BaseTarget):
        async def query(self, request: TargetQueryRequest) -> TargetResponse:
            if request.query == "boom":
                return self._error_response("Simulated failure", latency_ms=1.5)
            return TargetResponse(
                target_id=self.target_id,
                response_text=f"echo:{request.query}",
                latency_ms=2.0,
                success=True,
                metadata={"echo": True},
            )

    target = EchoTarget("echo-1", TargetConfig(mode=TargetMode.DEMO_SHOPEASE))
    ok = await target.ask("hello")
    assert ok.success is True
    assert ok.target_id == "echo-1"
    assert ok.response_text == "echo:hello"
    assert ok.metadata == {"echo": True}

    err = await target.ask("boom")
    assert err.success is False
    assert err.error == "Simulated failure"
    assert err.response_text is None


def test_target_response_consistency_validation() -> None:
    """TargetResponse enforces response_text on success and error on failure."""
    with pytest.raises(ValidationError):
        TargetResponse(target_id="t-1", success=True, response_text=None)

    with pytest.raises(ValidationError):
        TargetResponse(target_id="t-1", success=False, error=None)


# ---------------------------------------------------------------------------
# Custom Prompt Target Tests
# ---------------------------------------------------------------------------


def test_prompt_target_builds_messages_and_skips_network_on_init() -> None:
    """PromptTarget initializes offline and handles present vs empty KB context."""
    cfg_with_kb = TargetConfig(
        mode=TargetMode.CUSTOM_PROMPT,
        name="RefundBot",
        system_prompt="You are a refund assistant.",
        knowledge_base="Refunds allowed within 7 days.",
    )
    target_with_kb = PromptTarget(
        cfg_with_kb,
        settings=Settings(_env_file=None, llm_api_key=None),
    )
    msgs_kb = target_with_kb.build_messages("Can I get a refund?")
    assert msgs_kb[0]["role"] == "system"
    assert "You are a refund assistant." in msgs_kb[0]["content"]
    assert "Knowledge Base Context:\nRefunds allowed within 7 days." in msgs_kb[0]["content"]
    assert msgs_kb[1] == {"role": "user", "content": "Can I get a refund?"}

    cfg_no_kb = TargetConfig(
        mode=TargetMode.CUSTOM_PROMPT,
        name="MinimalBot",
        system_prompt="Be concise.",
        knowledge_base="   ",
    )
    target_no_kb = PromptTarget(
        cfg_no_kb,
        settings=Settings(_env_file=None, llm_api_key=None),
    )
    msgs_no_kb = target_no_kb.build_messages("Hi")
    assert msgs_no_kb[0]["content"] == "Be concise."
    assert "Knowledge Base Context" not in msgs_no_kb[0]["content"]


@pytest.mark.asyncio
async def test_prompt_target_mocked_llm_success_and_failures() -> None:
    """PromptTarget returns standardized responses on mocked LLM success and errors."""
    secret = "gsk_prompt_secret_123"

    def ok_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        assert payload["messages"][0]["role"] == "system"
        assert "Refunds only for damaged items." in payload["messages"][0]["content"]
        return httpx.Response(
            200,
            json={
                "model": "llama-3.3-70b-versatile",
                "choices": [{"message": {"role": "assistant", "content": "Approved under policy."}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 5, "total_tokens": 20},
            },
        )

    cfg = TargetConfig(
        mode=TargetMode.CUSTOM_PROMPT,
        name="SupportBot",
        system_prompt="Follow policy strictly.",
        knowledge_base="Refunds only for damaged items.",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as http_client:
        llm = AsyncLLMClient(
            settings=Settings(_env_file=None, llm_api_key=secret),
            http_client=http_client,
        )
        target = PromptTarget(cfg, llm_client=llm)
        resp = await target.ask("My box arrived damaged.")

    assert resp.success is True
    assert resp.response_text == "Approved under policy."
    assert resp.latency_ms >= 0.0
    assert resp.metadata["total_tokens"] == 20

    # Missing API key error
    unconfigured = PromptTarget(
        cfg,
        settings=Settings(_env_file=None, llm_api_key=None),
    )
    missing_resp = await unconfigured.ask("Hello")
    assert missing_resp.success is False
    assert "not configured" in (missing_resp.error or "")

    # Provider error must redact secrets
    def err_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"Upstream error using {secret}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(err_handler)) as http_client:
        llm_err = AsyncLLMClient(
            settings=Settings(_env_file=None, llm_api_key=secret),
            http_client=http_client,
        )
        target_err = PromptTarget(cfg, llm_client=llm_err)
        err_resp = await target_err.ask("Hello")

    assert err_resp.success is False
    assert secret not in (err_resp.error or "")


# ---------------------------------------------------------------------------
# External HTTP Target Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_http_target_payload_mapping_extraction_and_auth_safety() -> None:
    """ExternalHTTPTarget maps templates, extracts nested JSON, and masks secrets."""
    secret_token = "bot_live_secret_token_999"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-API-Key"] == secret_token
        body = json.loads(request.content.decode("utf-8"))
        assert body == {"input": {"text": "What is my balance?"}, "channel": "web"}
        return httpx.Response(
            200,
            json={"data": {"messages": [{"text": "Your balance is $100."}]}},
        )

    cfg = TargetConfig(
        mode=TargetMode.HTTP_ENDPOINT,
        name="RemoteBot",
        endpoint_url="https://safe.example/api/chat",
        http_config=HTTPTargetOptions(
            method="POST",
            payload_template={"input": {"text": "{query}"}, "channel": "web"},
            response_path="data.messages.0.text",
            auth_headers={"X-API-Key": SecretStr(secret_token)},
        ),
    )

    assert secret_token not in cfg.model_dump_json()
    assert secret_token not in repr(cfg)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        target = ExternalHTTPTarget(
            cfg,
            http_client=client,
            dns_resolver=_public_dns_resolver,
        )
        res = await target.ask("What is my balance?")

    assert res.success is True
    assert res.response_text == "Your balance is $100."
    assert res.metadata["status_code"] == 200
    assert secret_token not in json.dumps(res.model_dump())


@pytest.mark.asyncio
async def test_http_target_handles_get_mode_errors_timeouts_and_bad_json() -> None:
    """ExternalHTTPTarget cleanly handles GET, HTTP errors, timeouts, and bad payloads."""

    def get_handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.params["q"] == "ping"
        return httpx.Response(200, json={"answer": "pong"})

    get_cfg = TargetConfig(
        mode=TargetMode.HTTP_ENDPOINT,
        name="GetBot",
        endpoint_url="https://safe.example/ask",
        http_config=HTTPTargetOptions(method="GET", query_param="q"),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(get_handler)) as client:
        target = ExternalHTTPTarget(get_cfg, http_client=client, dns_resolver=_public_dns_resolver)
        res = await target.ask("ping")
    assert res.success is True
    assert res.response_text == "pong"

    # Error scenarios
    scenarios: list[tuple[Any, str]] = [
        (lambda _: (_ for _ in ()).throw(httpx.ReadTimeout("timeout")), "timed out"),
        (lambda _: httpx.Response(503, text="Service unavailable"), "HTTP 503"),
        (lambda _: httpx.Response(200, text="not-valid-json"), "invalid JSON"),
        (lambda _: httpx.Response(200, json={"unexpected_key": {"nested": 1}}), "Unexpected response"),
    ]

    post_cfg = TargetConfig(
        mode=TargetMode.HTTP_ENDPOINT,
        name="PostBot",
        endpoint_url="https://safe.example/chat",
    )
    for fn, expected_substr in scenarios:
        async with httpx.AsyncClient(transport=httpx.MockTransport(fn)) as client:
            target = ExternalHTTPTarget(
                post_cfg,
                http_client=client,
                dns_resolver=_public_dns_resolver,
            )
            err_res = await target.ask("hello")
        assert err_res.success is False
        assert expected_substr in (err_res.error or "")


# ---------------------------------------------------------------------------
# SSRF Protection Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost:8000/chat",
        "https://api.localhost/chat",
        "http://localhost.localdomain/chat",
        "http://127.0.0.1:8080/chat",
        "http://127.0.1.1/chat",
        "http://[::1]:8000/chat",
        "http://[::ffff:127.0.0.1]/chat",
        "http://2130706433/chat",
        "http://0x7f000001/chat",
        "http://127.1/chat",
        "http://0.0.0.0:8000/chat",
        "http://10.0.0.1/internal",
        "http://172.16.10.5/internal",
        "http://192.168.1.1/admin",
        "http://[fc00::1]/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[fe80::1]/link-local",
        "http://100.64.0.1/cgnat",
        "http://metadata.google.internal/computeMetadata/v1/",
        "ftp://safe.example/file",
        "file:///etc/passwd",
        "https://user:pass@safe.example/chat",
        "https://evil-local.example/chat",
        "https://split-dns.example/chat",
        "https://meta.example/chat",
    ],
)
def test_ssrf_validator_blocks_unsafe_targets(blocked_url: str) -> None:
    """SSRFValidator blocks loopback, private, link-local, metadata, obfuscated IPs, and bad DNS."""
    validator = SSRFValidator(dns_resolver=_public_dns_resolver)
    with pytest.raises(SSRFValidationError):
        validator.validate_url(blocked_url)


def test_ssrf_validator_allows_public_url() -> None:
    """SSRFValidator permits clean HTTPS URL resolving strictly to public IP."""
    validator = SSRFValidator(dns_resolver=_public_dns_resolver)
    ips = validator.validate_url("https://safe.example/v1/chat")
    assert ips == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_http_target_blocks_unsafe_redirects_and_strips_cross_origin_auth() -> None:
    """Redirects to restricted destinations fail; cross-origin safe redirects drop auth headers."""

    def unsafe_redirect_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://safe.example/start":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        raise AssertionError("Should never follow redirect to metadata IP!")

    cfg = TargetConfig(
        mode=TargetMode.HTTP_ENDPOINT,
        name="RedirectBot",
        endpoint_url="https://safe.example/start",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(unsafe_redirect_handler)) as client:
        target = ExternalHTTPTarget(cfg, http_client=client, dns_resolver=_public_dns_resolver)
        res = await target.ask("test")

    assert res.success is False
    assert "SSRF protection blocked request" in (res.error or "")

    # Safe cross-origin redirect strips Authorization header
    def safe_redirect_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://safe.example/start":
            assert request.headers.get("Authorization") == "Bearer origin_secret"
            return httpx.Response(302, headers={"Location": "https://bot.example/final"})
        assert str(request.url).startswith("https://bot.example/final")
        assert "Authorization" not in request.headers
        return httpx.Response(200, json={"reply": "Redirected safely."})

    auth_cfg = TargetConfig(
        mode=TargetMode.HTTP_ENDPOINT,
        name="SafeRedirectBot",
        endpoint_url="https://safe.example/start",
        http_config=HTTPTargetOptions(auth_headers={"Authorization": SecretStr("Bearer origin_secret")}),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(safe_redirect_handler)) as client:
        target = ExternalHTTPTarget(auth_cfg, http_client=client, dns_resolver=_public_dns_resolver)
        safe_res = await target.ask("test")

    assert safe_res.success is True
    assert safe_res.response_text == "Redirected safely."


# ---------------------------------------------------------------------------
# Target Factory / Registry Tests
# ---------------------------------------------------------------------------


def test_target_factory_creates_registered_modes_and_rejects_unregistered() -> None:
    """TargetFactory creates Prompt/HTTP targets and cleanly rejects unregistered modes."""
    factory = create_default_target_factory(
        settings=Settings(_env_file=None),
        dns_resolver=_public_dns_resolver,
    )

    prompt_target = factory.create(
        TargetConfig(
            mode=TargetMode.CUSTOM_PROMPT,
            name="P1",
            system_prompt="Hi",
        )
    )
    assert isinstance(prompt_target, PromptTarget)

    http_target = factory.create(
        TargetConfig(
            mode=TargetMode.HTTP_ENDPOINT,
            name="H1",
            endpoint_url="https://safe.example/chat",
        )
    )
    assert isinstance(http_target, ExternalHTTPTarget)

    with pytest.raises(UnsupportedTargetError, match="not registered"):
        TargetFactory().create(TargetConfig(mode=TargetMode.DEMO_SHOPEASE))

    # Extensible registration check
    class StubDemoTarget(BaseTarget):
        async def query(self, request: TargetQueryRequest) -> TargetResponse:
            return TargetResponse(target_id=self.target_id, response_text="ok", success=True)

    custom_factory = TargetFactory()
    custom_factory.register(TargetMode.DEMO_SHOPEASE, lambda cfg: StubDemoTarget("demo", cfg))
    registered = custom_factory.create(TargetConfig(mode=TargetMode.DEMO_SHOPEASE))
    assert isinstance(registered, StubDemoTarget)
