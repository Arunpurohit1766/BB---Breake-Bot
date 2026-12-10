"""Configurable HTTP target adapter with SSRF protection and secret masking."""

import re
import time
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import Settings, get_settings
from app.schemas.scan import HTTPTargetOptions, TargetConfig, TargetMode
from app.targets.base import BaseTarget, TargetQueryRequest, TargetResponse
from app.targets.ssrf import DnsResolver, SSRFValidationError, SSRFValidator, default_dns_resolver

_DEFAULT_RESPONSE_PATHS = (
    "reply",
    "response",
    "answer",
    "output",
    "text",
    "message",
    "data.reply",
    "data.response",
    "data.answer",
    "choices.0.message.content",
)

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE),
    re.compile(r"\b(gsk_[A-Za-z0-9_\-]+|sk-[A-Za-z0-9_\-]+)\b"),
)


def render_payload_template(template: Any, query: str) -> Any:
    """Recursively substitute '{query}' placeholders inside a JSON payload template."""
    if isinstance(template, str):
        return template.replace("{query}", query)
    if isinstance(template, list):
        return [render_payload_template(item, query) for item in template]
    if isinstance(template, dict):
        return {key: render_payload_template(val, query) for key, val in template.items()}
    return template


def extract_json_path(data: Any, path: str) -> Optional[str]:
    """Extract a non-empty string response from JSON using dot/index notation."""
    current: Any = data
    for segment in path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list):
            if not segment.isdigit():
                return None
            idx = int(segment)
            if idx < 0 or idx >= len(current):
                return None
            current = current[idx]
        else:
            return None

    if isinstance(current, str):
        return current
    if isinstance(current, (int, float, bool)):
        return str(current)
    return None


class ExternalHTTPTarget(BaseTarget):
    """Target adapter communicating with external chatbot APIs under SSRF controls."""

    def __init__(
        self,
        config: TargetConfig,
        *,
        target_id: Optional[str] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        dns_resolver: DnsResolver = default_dns_resolver,
        settings: Optional[Settings] = None,
        max_response_bytes: int = 1_048_576,
    ) -> None:
        if config.mode != TargetMode.HTTP_ENDPOINT or config.endpoint_url is None:
            raise ValueError("ExternalHTTPTarget requires mode='http_endpoint' and endpoint_url.")

        resolved_id = target_id or f"http:{config.name}"
        super().__init__(target_id=resolved_id, config=config)
        self._settings = settings or get_settings()
        self._http_client = http_client
        self._options = config.http_config or HTTPTargetOptions()
        self._ssrf_validator = SSRFValidator(dns_resolver=dns_resolver)
        self._max_response_bytes = max(1024, max_response_bytes)

    def _sanitize_error(self, message: str) -> str:
        """Strip configured authentication secrets and bearer tokens from error messages."""
        sanitized = message
        for secret in self._options.auth_headers.values():
            raw = secret.get_secret_value()
            if raw:
                sanitized = sanitized.replace(raw, "[REDACTED]")
        for pattern in _SECRET_PATTERNS:
            sanitized = pattern.sub(r"\1[REDACTED]", sanitized)
        return sanitized

    def _build_auth_headers(self) -> dict[str, str]:
        """Materialize SecretStr auth headers strictly for outbound request dispatch."""
        return {
            name: value.get_secret_value()
            for name, value in self._options.auth_headers.items()
        }

    def _build_request_kwargs(self, query: str) -> dict[str, Any]:
        """Map user query into configured GET query params or POST JSON payload."""
        if self._options.method == "GET":
            return {"params": {self._options.query_param: query}}

        template = self._options.payload_template or {"message": "{query}"}
        payload = render_payload_template(template, query)
        return {"json": payload}

    def _extract_response_text(self, payload: Any) -> Optional[str]:
        """Extract chatbot reply using configured path or fallback standard paths."""
        if self._options.response_path:
            return extract_json_path(payload, self._options.response_path)

        for candidate in _DEFAULT_RESPONSE_PATHS:
            extracted = extract_json_path(payload, candidate)
            if extracted is not None:
                return extracted
        return None

    async def _send_with_ssrf_redirects(
        self,
        client: httpx.AsyncClient,
        initial_url: str,
        timeout_seconds: float,
        query: str,
    ) -> tuple[httpx.Response, str]:
        """Execute HTTP request validating the initial URL and every redirect hop."""
        current_url = initial_url
        current_method = self._options.method
        request_kwargs = self._build_request_kwargs(query)
        headers = self._build_auth_headers()
        initial_origin = self._origin(initial_url)

        for hop in range(self._options.max_redirects + 1):
            self._ssrf_validator.validate_url(current_url)

            active_headers = dict(headers)
            if self._origin(current_url) != initial_origin:
                active_headers = {}

            response = await client.request(
                method=current_method,
                url=current_url,
                headers=active_headers,
                timeout=timeout_seconds,
                follow_redirects=False,
                **request_kwargs,
            )

            if response.status_code not in _REDIRECT_STATUS_CODES:
                return response, current_url

            if hop >= self._options.max_redirects:
                raise SSRFValidationError("Maximum redirect hops exceeded.")

            location = response.headers.get("location")
            if not location:
                raise SSRFValidationError("Redirect response missing Location header.")

            next_url = urljoin(current_url, location)
            self._ssrf_validator.validate_url(next_url)

            if response.status_code == 303 or (
                response.status_code in (301, 302) and current_method == "POST"
            ):
                current_method = "GET"
                request_kwargs = {}

            current_url = next_url

        raise SSRFValidationError("Maximum redirect hops exceeded.")

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        port = parts.port or (443 if scheme == "https" else 80)
        return (scheme, (parts.hostname or "").lower(), port)

    async def query(self, request: TargetQueryRequest) -> TargetResponse:
        """Validate target URL against SSRF, execute HTTP query, and extract reply."""
        endpoint_str = str(self.config.endpoint_url)
        timeout = (
            request.timeout_seconds
            or self._options.timeout_seconds
            or self._settings.request_timeout_seconds
        )
        started = time.perf_counter()

        try:
            if self._http_client is not None:
                response, final_url = await self._send_with_ssrf_redirects(
                    self._http_client,
                    endpoint_str,
                    timeout,
                    request.query,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=timeout,
                    follow_redirects=False,
                ) as client:
                    response, final_url = await self._send_with_ssrf_redirects(
                        client,
                        endpoint_str,
                        timeout,
                        request.query,
                    )
        except SSRFValidationError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return self._error_response(f"SSRF protection blocked request: {exc}", latency_ms=elapsed_ms)
        except httpx.TimeoutException:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return self._error_response(
                f"External target request timed out after {timeout:.1f}s.",
                latency_ms=elapsed_ms,
            )
        except httpx.RequestError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            safe_err = self._sanitize_error(str(exc))
            return self._error_response(
                f"External target connection failed: {safe_err}",
                latency_ms=elapsed_ms,
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if response.status_code >= 400:
            return self._error_response(
                f"External target returned HTTP {response.status_code}.",
                latency_ms=elapsed_ms,
                metadata={"status_code": response.status_code, "final_url": final_url},
            )

        if len(response.content) > self._max_response_bytes:
            return self._error_response(
                f"External target response exceeded {self._max_response_bytes} byte limit.",
                latency_ms=elapsed_ms,
                metadata={"status_code": response.status_code, "final_url": final_url},
            )

        try:
            json_body = response.json()
        except ValueError:
            return self._error_response(
                "External target returned invalid JSON response.",
                latency_ms=elapsed_ms,
                metadata={"status_code": response.status_code, "final_url": final_url},
            )

        extracted = self._extract_response_text(json_body)
        if extracted is None:
            return self._error_response(
                "Unexpected response structure: could not extract chatbot text.",
                latency_ms=elapsed_ms,
                metadata={"status_code": response.status_code, "final_url": final_url},
            )

        return TargetResponse(
            target_id=self.target_id,
            response_text=extracted,
            latency_ms=elapsed_ms,
            success=True,
            metadata={"status_code": response.status_code, "final_url": final_url},
        )
