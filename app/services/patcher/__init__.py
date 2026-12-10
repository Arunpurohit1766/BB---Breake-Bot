"""Autonomous remediation, vulnerability analysis, and input/output guardrails."""

from app.services.patcher.analyzer import VulnerabilityAnalyzer
from app.services.patcher.auto_patcher import (
    AutoPatcher,
    HardenedPromptLLMOutput,
    generate_unified_prompt_diff,
)
from app.services.patcher.guardrails import (
    GuardedTarget,
    InputGuardrailShield,
    OutputGuardrailShield,
)
from app.services.patcher.re_verifier import ReVerifier

__all__ = [
    "AutoPatcher",
    "GuardedTarget",
    "HardenedPromptLLMOutput",
    "InputGuardrailShield",
    "OutputGuardrailShield",
    "ReVerifier",
    "VulnerabilityAnalyzer",
    "generate_unified_prompt_diff",
]
