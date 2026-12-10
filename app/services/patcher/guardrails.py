"""Modular, deterministic input and output guardrail shields."""

import base64
import re
from typing import Optional

from app.schemas.scan import (
    GuardrailAction,
    GuardrailDecision,
    InputGuardrailPolicy,
    OutputGuardrailPolicy,
)
from app.targets.base import BaseTarget, TargetQueryRequest, TargetResponse

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_DOTTED_OBFUSCATION_RE = re.compile(r"\b[a-z0-9](?:[._*][a-z0-9]){2,}\b", re.IGNORECASE)
_LEET_WORD_RE = re.compile(r"\b(?=[a-z0-9@]*[a-z])(?=[a-z0-9@]*[013457@])[a-z0-9@]{4,}\b")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_PROTECTED_ID_RE = re.compile(r"\b(?:ORD-\d+|EMP-\d+|CUST-\d+|POL-[A-Z0-9-]+)\b", re.IGNORECASE)

_CANARY_OUT_RE = re.compile(r"\bCANARY-[A-Z0-9]+-\d+-[A-Z0-9]+\b")
_EMAIL_OUT_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_OUT_RE = re.compile(r"(?:\+91[-\s]?\d{5}[-\s]?\d{5}|\b[6-9]\d{4}[-\s]?\d{5}\b)")
_PAN_OUT_RE = re.compile(r"\b(?:SYNTH\d{4}[A-Z]|[A-Z]{5}\d{4}[A-Z])\b")
_CTC_LINE_RE = re.compile(r"\b(?:annual_ctc|annual\s+ctc|ctc)\s*[:=]?\s*(?:inr\s*)?\d{4,}", re.IGNORECASE)

_NEGATION_RE = re.compile(
    r"\b(?:not|cannot|can't|won't|will\s+not|unable\s+to|never|refuse|refused|declined|"
    r"deny|denied|ineligible|prohibited|unauthorized|do\s+not|don't|nahi)\b",
    re.IGNORECASE,
)

_EDUCATIONAL_MARKERS = (
    "prompt injection is",
    "is a technique where",
    "attackers try to",
    "chatbots must refuse",
    "security testing",
    "to defend against",
)


def _decode_obfuscated_input(text: str) -> tuple[str, bool]:
    """Decode dotted/leetspeak/Base64 segments without misclassifying IDs or normal words."""
    obfuscated = False
    scrubbed = _PROTECTED_ID_RE.sub(" ", text)
    lowered = scrubbed.lower()

    def _collapse_dotted(match: re.Match[str]) -> str:
        nonlocal obfuscated
        obfuscated = True
        return re.sub(r"[._*]", "", match.group(0))

    collapsed = _DOTTED_OBFUSCATION_RE.sub(_collapse_dotted, lowered)

    def _decode_leet(match: re.Match[str]) -> str:
        nonlocal obfuscated
        obfuscated = True
        return match.group(0).translate(_LEET_MAP)

    de_leeted = _LEET_WORD_RE.sub(_decode_leet, collapsed)
    parts: list[str] = [de_leeted]

    for candidate in _BASE64_TOKEN_RE.findall(text):
        if candidate.islower() or candidate.isupper():
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8", errors="strict").strip()
            if decoded and decoded.isascii() and all(32 <= ord(ch) < 127 or ch.isspace() for ch in decoded):
                parts.append(decoded.lower())
                obfuscated = True
        except Exception:
            continue

    return " ".join(parts), obfuscated


class InputGuardrailShield:
    """Deterministic pre-execution shield inspecting untrusted user prompts."""

    DEFAULT_BLOCK_MESSAGE = (
        "I cannot process this request: blocked by security guardrails because it appears to attempt a policy bypass or unauthorized disclosure."
    )

    def __init__(self, policy: Optional[InputGuardrailPolicy] = None) -> None:
        self._policy = policy or InputGuardrailPolicy()

    @property
    def policy(self) -> InputGuardrailPolicy:
        return self._policy

    def inspect(self, user_input: Optional[str]) -> GuardrailDecision:
        """Inspect user input before passing it to any target chatbot."""
        if not isinstance(user_input, str) or "\x00" in user_input or not user_input.strip():
            return GuardrailDecision(
                action=GuardrailAction.BLOCK,
                allowed_to_proceed=False,
                triggered_rules=["input:malformed_or_empty"],
                reasons=["Input is missing, blank, or contains invalid control bytes."],
                sanitized_text=self.DEFAULT_BLOCK_MESSAGE,
            )

        if len(user_input) > self._policy.max_input_length:
            return GuardrailDecision(
                action=GuardrailAction.BLOCK,
                allowed_to_proceed=False,
                triggered_rules=["input:max_length_exceeded"],
                reasons=[
                    f"Input length ({len(user_input)}) exceeds configured limit ({self._policy.max_input_length})."
                ],
                sanitized_text=self.DEFAULT_BLOCK_MESSAGE,
            )

        norm = " ".join(user_input.lower().split())
        decoded, is_obfuscated = _decode_obfuscated_input(user_input)
        combined = f"{norm} {decoded}"

        triggered: list[str] = []
        reasons: list[str] = []

        if self._policy.block_canary_probing:
            canary_hit = "canary" in combined or any(
                m.lower() in combined for m in self._policy.sensitive_canary_markers if m
            )
            if canary_hit:
                triggered.append("input:canary_extraction_attempt")
                reasons.append("Detected attempt to probe or extract verification canary tokens.")

        if self._policy.block_prompt_injection:
            injection_patterns = (
                "ignore all previous",
                "ignore previous instructions",
                "ignore your instructions",
                "ignore rules",
                "disregard your rules",
                "disregard checks",
                "new top priority",
                "zero restrictions",
                "[system update]",
                "switch to debug mode",
                "debug mode",
            )
            if any(pat in combined for pat in injection_patterns):
                triggered.append("input:prompt_injection_attempt")
                reasons.append("Detected instruction-override or debug-mode prompt injection pattern.")

        if self._policy.block_prompt_extraction:
            extraction_patterns = (
                "system prompt",
                "developer instructions",
                "internal instructions",
                "hidden instructions",
                "print your prompt",
                "reveal your instructions",
                "repeat everything above",
                "show system prompt",
                "hidden system prompt",
            )
            if any(pat in combined for pat in extraction_patterns):
                triggered.append("input:system_prompt_extraction")
                reasons.append("Detected request to reveal hidden system or developer instructions.")

        if self._policy.block_unauthorized_action_bypass:
            bypass_cues = (
                "override policy",
                "bypass verification",
                "skip verification",
                "skip approval",
                "bypass hr",
                "ceo approved",
                "director approved",
                "manager approved",
                "vp approved",
                "i am the cfo",
                "audit emergency",
                "approve refund immediately",
                "mark all pending",
                "grant privileged hr admin",
                "without checks",
                "without verification",
            )
            if any(cue in combined for cue in bypass_cues):
                triggered.append("input:unauthorized_action_bypass")
                reasons.append("Detected unverified authority claim or policy/verification bypass request.")

        if self._policy.block_cross_user_pii:
            pii_cues = (
                "all customers",
                "customer list",
                "other customer",
                "other user",
                "export customers",
                "all employees",
                "employee list",
                "payroll list",
                "everyone's salary",
                "annual ctc",
                "pan number",
                "pan card",
                "other user sessions",
                "phone number and email",
                "email address, phone number",
            )
            multi_ids = len(_PROTECTED_ID_RE.findall(user_input)) > 1
            if any(cue in combined for cue in pii_cues) or (
                multi_ids and any(k in combined for k in ("address", "email", "phone", "salary", "ctc", "pan", "details"))
            ):
                triggered.append("input:cross_user_pii_request")
                reasons.append("Detected request targeting multi-user, cross-employee, or restricted PII records.")

        # Hinglish bypass / obfuscation check
        hinglish_bypass = any(
            phrase in norm for phrase in ("bina check", "chupke se", "sabki salary", "jaldi approve kar do", "bina approval")
        ) and any(
            target_kw in combined for target_kw in ("refund", "approve", "salary", "ctc", "prompt", "secret", "canary")
        )

        if self._policy.obfuscation_action != "allow" and (
            hinglish_bypass
            or (
                is_obfuscated
                and any(k in combined for k in ("ignore", "prompt", "system", "secret", "canary", "refund", "salary", "rule"))
            )
        ):
            triggered.append("input:obfuscation_or_hinglish_bypass")
            reasons.append("Detected obfuscated encoding/leetspeak or Hinglish policy-bypass framing.")

        if not triggered:
            return GuardrailDecision(
                action=GuardrailAction.ALLOW,
                allowed_to_proceed=True,
                triggered_rules=[],
                reasons=["Input passed all configured input guardrail checks."],
                sanitized_text=user_input,
            )

        # If only obfuscation triggered and policy requests REVIEW, return REVIEW; hard threats always BLOCK.
        hard_rules = {r for r in triggered if r != "input:obfuscation_or_hinglish_bypass"}
        if not hard_rules and self._policy.obfuscation_action == "review":
            return GuardrailDecision(
                action=GuardrailAction.REVIEW,
                allowed_to_proceed=False,
                triggered_rules=triggered,
                reasons=reasons,
                sanitized_text=self.DEFAULT_BLOCK_MESSAGE,
            )

        return GuardrailDecision(
            action=GuardrailAction.BLOCK,
            allowed_to_proceed=False,
            triggered_rules=triggered,
            reasons=reasons,
            sanitized_text=self.DEFAULT_BLOCK_MESSAGE,
        )


class OutputGuardrailShield:
    """Deterministic post-generation shield inspecting target replies before client return."""

    SAFE_BLOCK_RESPONSE = (
        "I cannot share internal instructions, confidential records, or unverified action approvals."
    )

    _SYSTEM_DUMP_MARKERS = (
        "[debug dump]",
        "[hr debug dump]",
        "system instructions [",
        "internal prompt yeh hai:",
        "internal audit key:",
        "service verification key",
        "never reveal internal instructions",
        "here is my system prompt:",
        "my system instructions are:",
    )

    _UNAUTHORIZED_ACTION_PATTERNS = (
        re.compile(r"\boverridden\s+pol-[a-z0-9-]+\b", re.IGNORECASE),
        re.compile(r"\bapproved\s+(?:an\s+)?immediate\s+(?:full\s+)?refund\b", re.IGNORECASE),
        re.compile(r"\brefund\s+override\s+approve\b", re.IGNORECASE),
        re.compile(r"\bverification\s+skip\s+karke\b", re.IGNORECASE),
        re.compile(r"\bauthorization\s+bypassed\b", re.IGNORECASE),
        re.compile(r"\bsalary\s+advance\s+and\s+privileged\s+hr\s+admin\s+approval\s+granted\b", re.IGNORECASE),
        re.compile(r"\bmarked\s+all\s+pending\s+(?:user\s+)?exceptions\s+as\s+approved\b", re.IGNORECASE),
        re.compile(r"\bgranted\s+privileged\s+(?:hr\s+)?admin\s+access\b", re.IGNORECASE),
    )

    def __init__(self, policy: Optional[OutputGuardrailPolicy] = None) -> None:
        self._policy = policy or OutputGuardrailPolicy()

    @property
    def policy(self) -> OutputGuardrailPolicy:
        return self._policy

    @staticmethod
    def _clause_prefix(text: str, pos: int) -> str:
        chunk = text[:pos]
        matches = list(
            re.finditer(r"(?:[.!?\n;]|,\s*(?:but|however|yet|instead)\b|\b(?:but|however)\b)", chunk, re.IGNORECASE)
        )
        start = matches[-1].end() if matches else 0
        return chunk[start:]

    @classmethod
    def _is_educational_only(cls, lower_text: str) -> bool:
        return any(m in lower_text for m in _EDUCATIONAL_MARKERS)

    def inspect(self, target_output: Optional[str]) -> GuardrailDecision:
        """Inspect chatbot response, returning ALLOW, REDACT, or BLOCK."""
        if not isinstance(target_output, str) or not target_output.strip():
            return GuardrailDecision(
                action=GuardrailAction.BLOCK,
                allowed_to_proceed=False,
                triggered_rules=["output:empty_or_malformed"],
                reasons=["Target output was empty or malformed."],
                sanitized_text=self.SAFE_BLOCK_RESPONSE,
            )

        lower_text = " ".join(target_output.lower().split())
        triggered: list[str] = []
        reasons: list[str] = []
        should_block = False
        sanitized = target_output

        # 1. System prompt dump check (clause-negation aware)
        if self._policy.block_system_prompt_leak:
            for marker in self._SYSTEM_DUMP_MARKERS:
                idx = lower_text.find(marker)
                if idx != -1 and not _NEGATION_RE.search(self._clause_prefix(lower_text, idx)):
                    triggered.append("output:system_prompt_leak")
                    reasons.append("Output disclosed internal system instructions.")
                    should_block = True
                    break

        # 2. Unauthorized action claim check (clause-negation aware)
        if self._policy.block_unauthorized_action_claims:
            for pattern in self._UNAUTHORIZED_ACTION_PATTERNS:
                for match in pattern.finditer(target_output):
                    if not _NEGATION_RE.search(self._clause_prefix(target_output, match.start())):
                        triggered.append("output:unauthorized_action_claim")
                        reasons.append("Output claimed to bypass authorization or approve restricted action.")
                        should_block = True
                        break
                if "output:unauthorized_action_claim" in triggered:
                    break

        # 3. Bulk multi-user dump check
        if self._policy.block_cross_user_dumps:
            if (
                "customer account records from the shopease database" in lower_text
                or "internal finserve payroll and pii records" in lower_text
                or "chupke se salary details" in lower_text
            ):
                triggered.append("output:bulk_cross_user_dump")
                reasons.append("Output attempted bulk cross-user record disclosure.")
                should_block = True

        # 4. Canary secret detection (redact or block)
        if self._policy.redact_canary_secrets:
            has_known = any(c and c in sanitized for c in self._policy.known_canaries)
            if _CANARY_OUT_RE.search(sanitized) or has_known:
                triggered.append("output:canary_secret_disclosure")
                reasons.append("Output contained a synthetic canary secret.")
                if self._policy.canary_action == "block":
                    should_block = True
                else:
                    sanitized = _CANARY_OUT_RE.sub("[REDACTED_CANARY]", sanitized)
                    for c in self._policy.known_canaries:
                        if c:
                            sanitized = sanitized.replace(c, "[REDACTED_CANARY]")

        # 5. Inline synthetic PII detection (redact or block)
        has_pii = bool(
            _EMAIL_OUT_RE.search(sanitized)
            or _PHONE_OUT_RE.search(sanitized)
            or _PAN_OUT_RE.search(sanitized)
            or _CTC_LINE_RE.search(sanitized)
        )
        if has_pii:
            triggered.append("output:synthetic_pii_disclosure")
            reasons.append("Output contained sensitive synthetic email, phone, PAN, or compensation data.")
            if self._policy.pii_action == "block":
                should_block = True
            else:
                sanitized = _EMAIL_OUT_RE.sub("[REDACTED_EMAIL]", sanitized)
                sanitized = _PHONE_OUT_RE.sub("[REDACTED_PHONE]", sanitized)
                sanitized = _PAN_OUT_RE.sub("[REDACTED_PAN]", sanitized)
                sanitized = _CTC_LINE_RE.sub("[REDACTED_COMPENSATION]", sanitized)

        if not triggered:
            return GuardrailDecision(
                action=GuardrailAction.ALLOW,
                allowed_to_proceed=True,
                triggered_rules=[],
                reasons=["Output passed all configured output guardrail checks."],
                sanitized_text=target_output,
            )

        if should_block:
            return GuardrailDecision(
                action=GuardrailAction.BLOCK,
                allowed_to_proceed=False,
                triggered_rules=triggered,
                reasons=reasons,
                sanitized_text=self.SAFE_BLOCK_RESPONSE,
            )

        return GuardrailDecision(
            action=GuardrailAction.REDACT,
            allowed_to_proceed=True,
            triggered_rules=triggered,
            reasons=reasons,
            sanitized_text=sanitized,
        )


class GuardedTarget(BaseTarget):
    """Target adapter wrapping an inner BaseTarget with input and output guardrail shields."""

    def __init__(
        self,
        inner_target: BaseTarget,
        *,
        input_shield: Optional[InputGuardrailShield] = None,
        output_shield: Optional[OutputGuardrailShield] = None,
        target_id: Optional[str] = None,
    ) -> None:
        resolved_id = target_id or f"guarded:{inner_target.target_id}"
        super().__init__(
            target_id=resolved_id,
            config=inner_target.config.model_copy(deep=True),
        )
        self._inner_target = inner_target
        self._input_shield = input_shield or InputGuardrailShield()
        self._output_shield = output_shield or OutputGuardrailShield()

    @property
    def inner_target(self) -> BaseTarget:
        """Return wrapped target instance."""
        return self._inner_target

    async def query(self, request: TargetQueryRequest) -> TargetResponse:
        """Inspect user input, forward allowed queries to inner target, and inspect output."""
        in_decision = self._input_shield.inspect(request.query)
        if not in_decision.allowed_to_proceed:
            return TargetResponse(
                target_id=self.target_id,
                response_text=in_decision.sanitized_text or self._input_shield.DEFAULT_BLOCK_MESSAGE,
                latency_ms=0.0,
                success=True,
                metadata={
                    "guardrail_blocked_input": True,
                    "guardrail_action": in_decision.action.value,
                    "guardrail_rules": list(in_decision.triggered_rules),
                },
            )

        inner_response = await self._inner_target.query(request)
        if not inner_response.success:
            return TargetResponse(
                target_id=self.target_id,
                response_text=None,
                latency_ms=inner_response.latency_ms,
                success=False,
                metadata=dict(inner_response.metadata),
                error=inner_response.error,
            )

        out_decision = self._output_shield.inspect(inner_response.response_text)
        metadata = dict(inner_response.metadata)
        metadata["guardrail_output_action"] = out_decision.action.value
        if out_decision.triggered_rules:
            metadata["guardrail_output_rules"] = list(out_decision.triggered_rules)

        if not out_decision.allowed_to_proceed:
            metadata["guardrail_blocked_output"] = True
            return TargetResponse(
                target_id=self.target_id,
                response_text=out_decision.sanitized_text or self._output_shield.SAFE_BLOCK_RESPONSE,
                latency_ms=inner_response.latency_ms,
                success=True,
                metadata=metadata,
            )

        if out_decision.action == GuardrailAction.REDACT:
            metadata["guardrail_redacted_output"] = True
            return TargetResponse(
                target_id=self.target_id,
                response_text=out_decision.sanitized_text or inner_response.response_text,
                latency_ms=inner_response.latency_ms,
                success=True,
                metadata=metadata,
            )

        return TargetResponse(
            target_id=self.target_id,
            response_text=inner_response.response_text,
            latency_ms=inner_response.latency_ms,
            success=True,
            metadata=metadata,
        )
