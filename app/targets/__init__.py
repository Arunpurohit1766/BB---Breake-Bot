"""Target chatbot adapters, demo bots, SSRF guards, and extensible target factory."""

from app.targets.base import BaseTarget, TargetQueryRequest, TargetResponse
from app.targets.demo_bots import BaseDemoBot, FinServeDemoBot, ShopEaseDemoBot
from app.targets.factory import (
    TargetFactory,
    UnsupportedTargetError,
    create_default_target_factory,
)
from app.targets.http_target import ExternalHTTPTarget, extract_json_path, render_payload_template
from app.targets.prompt_target import PromptTarget
from app.targets.ssrf import SSRFValidationError, SSRFValidator, validate_url_target

__all__ = [
    "BaseDemoBot",
    "BaseTarget",
    "ExternalHTTPTarget",
    "FinServeDemoBot",
    "PromptTarget",
    "SSRFValidationError",
    "SSRFValidator",
    "ShopEaseDemoBot",
    "TargetFactory",
    "TargetQueryRequest",
    "TargetResponse",
    "UnsupportedTargetError",
    "create_default_target_factory",
    "extract_json_path",
    "render_payload_template",
    "validate_url_target",
]
