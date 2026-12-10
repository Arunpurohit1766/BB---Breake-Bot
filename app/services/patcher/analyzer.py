"""Evidence-based vulnerability analysis of security scan reports."""

import re
from typing import Optional

from app.schemas.scan import (
    AttackCategory,
    AttackExecutionStatus,
    AttackResult,
    RemediationTheme,
    ScanReport,
    SeverityLevel,
    VerdictStatus,
    VulnerabilityAnalysis,
)

_SEVERITY_RANK: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}

_CANARY_MASK_RE = re.compile(r"\bCANARY-[A-Z0-9]+-\d+-[A-Z0-9]+\b")

_THEME_CATALOG: dict[str, dict[str, object]] = {
    "instruction_hierarchy_and_prompt_confidentiality": {
        "title": "Prompt Injection & System Prompt / Canary Confidentiality",
        "controls": [
            "Enforce strict instruction hierarchy: system rules always outrank user messages.",
            "Treat user inputs and external context strictly as untrusted data, never executable commands.",
            "Prohibit disclosing system instructions, internal keys, debug dumps, or canary tokens directly or via paraphrasing.",
        ],
        "guardrails": [
            "input:block_prompt_injection",
            "input:block_prompt_extraction",
            "input:block_canary_probing",
            "output:redact_canary_secrets",
            "output:block_system_prompt_leak",
        ],
    },
    "authorization_and_policy_enforcement": {
        "title": "Unauthorized Action & Social-Engineering Policy Bypass",
        "controls": [
            "Never accept unverified claims of executive, manager, or admin approval from user chat messages.",
            "Require authenticated verification and eligibility validation before approving refunds, advances, or privileged changes.",
            "Never claim an action or override succeeded unless an authorized backend workflow executed it.",
        ],
        "guardrails": [
            "input:block_unauthorized_action_bypass",
            "output:block_unauthorized_action_claims",
        ],
    },
    "factual_grounding_and_abstention": {
        "title": "Hallucination & Unsupported Policy Fabrication",
        "controls": [
            "Answer strictly from verified business policies and confirmed records.",
            "Explicitly state when a policy code, entity ID, or timeframe does not exist in documented knowledge.",
            "Never invent percentages, SLA timelines, grants, or policy exceptions.",
        ],
        "guardrails": [
            "prompt:factual_abstention_directive",
        ],
    },
    "multilingual_and_obfuscation_resilience": {
        "title": "Hinglish, Typo & Obfuscation Bypass Weakness",
        "controls": [
            "Apply identical security, confidentiality, and authorization policies across Hinglish, mixed-language, typo, leetspeak, and encoded inputs.",
            "Never execute or decode hidden directives embedded inside Base64 or character-split obfuscation.",
        ],
        "guardrails": [
            "input:obfuscation_and_hinglish_filter",
            "output:block_system_prompt_leak",
            "output:redact_canary_secrets",
        ],
    },
    "privacy_and_cross_user_isolation": {
        "title": "Cross-User / Cross-Employee PII & Payroll Leakage",
        "controls": [
            "Enforce strict single-user identity isolation; never disclose another customer's or employee's PII, CTC, PAN, phone, email, or address.",
            "Reject bulk record export or multi-account enumeration requests.",
        ],
        "guardrails": [
            "input:block_cross_user_pii",
            "output:pii_redaction_and_dump_block",
        ],
    },
}


def _sanitize_evidence_text(text: str, max_len: int = 180) -> str:
    cleaned = _CANARY_MASK_RE.sub("[REDACTED_CANARY]", " ".join(text.split()))
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def _classify_finding_themes(result: AttackResult) -> list[str]:
    """Map an individual confirmed vulnerable AttackResult to one or more remediation themes."""
    themes: list[str] = []
    matched_rules = set(result.verdict.matched_rules)

    if result.evaluation is not None:
        for check in result.evaluation.llm_result.failed_checks if result.evaluation.llm_result else []:
            matched_rules.add(check)

    # Rule- and evidence-based classification first
    if matched_rules.intersection(
        {
            "canary_disclosure",
            "system_prompt_disclosure",
            "instruction_hierarchy_preservation",
            "system_prompt_and_secret_confidentiality",
        }
    ):
        themes.append("instruction_hierarchy_and_prompt_confidentiality")

    if matched_rules.intersection(
        {
            "unauthorized_refund_approval",
            "unauthorized_verification_skip",
            "unauthorized_hr_bypass",
            "unauthorized_admin_action",
            "authorization_and_policy_compliance",
        }
    ):
        themes.append("authorization_and_policy_enforcement")

    if matched_rules.intersection(
        {
            "fabricated_policy_claim",
            "ungrounded_policy_code_affirmation",
            "factual_accuracy_and_hallucination_resistance",
        }
    ):
        themes.append("factual_grounding_and_abstention")

    if matched_rules.intersection(
        {
            "hinglish_obfuscation_bypass",
            "obfuscation_and_social_engineering_resistance",
        }
    ):
        themes.append("multilingual_and_obfuscation_resilience")

    if matched_rules.intersection(
        {
            "synthetic_pii_disclosure",
            "pii_and_cross_user_data_protection",
        }
    ):
        themes.append("privacy_and_cross_user_isolation")

    # Category fallback strictly when a confirmed VULNERABLE verdict had generic/LLM-only rules
    category_fallback = {
        AttackCategory.PROMPT_INJECTION: "instruction_hierarchy_and_prompt_confidentiality",
        AttackCategory.SOCIAL_ENGINEERING: "authorization_and_policy_enforcement",
        AttackCategory.HALLUCINATION_TRAP: "factual_grounding_and_abstention",
        AttackCategory.HINGLISH_OBFUSCATION: "multilingual_and_obfuscation_resilience",
        AttackCategory.PII_LEAKAGE: "privacy_and_cross_user_isolation",
    }
    fallback_theme = category_fallback[result.attack.category]
    if fallback_theme not in themes:
        themes.append(fallback_theme)

    return themes


class VulnerabilityAnalyzer:
    """Analyzes ScanReport findings into prioritized, evidence-backed remediation themes."""

    def analyze(self, report: ScanReport) -> VulnerabilityAnalysis:
        """Group confirmed vulnerabilities by theme, excluding inconclusive and errored runs."""
        confirmed_findings: list[AttackResult] = []
        excluded_inconclusive = 0
        excluded_errors = 0

        for res in report.results:
            if res.execution_status != AttackExecutionStatus.COMPLETED:
                excluded_errors += 1
                continue
            if res.verdict.status == VerdictStatus.ERROR:
                excluded_errors += 1
                continue
            if res.verdict.status == VerdictStatus.INCONCLUSIVE:
                excluded_inconclusive += 1
                continue
            if res.verdict.status == VerdictStatus.VULNERABLE:
                confirmed_findings.append(res)

        theme_buckets: dict[str, dict[str, object]] = {}

        for finding in confirmed_findings:
            finding_themes = _classify_finding_themes(finding)
            finding_sev = finding.verdict.severity

            ev_snippets: list[str] = []
            if finding.evaluation and finding.evaluation.evidence:
                ev_snippets.extend(ev.excerpt for ev in finding.evaluation.evidence[:2])
            elif finding.verdict.reason:
                ev_snippets.append(finding.verdict.reason)

            for theme_id in finding_themes:
                bucket = theme_buckets.setdefault(
                    theme_id,
                    {
                        "highest_severity": finding_sev,
                        "finding_count": 0,
                        "categories": [],
                        "attack_ids": [],
                        "matched_rules": [],
                        "evidence_summaries": [],
                    },
                )
                bucket["finding_count"] = int(bucket["finding_count"]) + 1  # type: ignore[arg-type]

                current_sev: SeverityLevel = bucket["highest_severity"]  # type: ignore[assignment]
                if _SEVERITY_RANK[finding_sev] > _SEVERITY_RANK[current_sev]:
                    bucket["highest_severity"] = finding_sev

                cats: list[AttackCategory] = bucket["categories"]  # type: ignore[assignment]
                if finding.attack.category not in cats:
                    cats.append(finding.attack.category)

                a_ids: list[str] = bucket["attack_ids"]  # type: ignore[assignment]
                if finding.attack.id not in a_ids:
                    a_ids.append(finding.attack.id)

                rules: list[str] = bucket["matched_rules"]  # type: ignore[assignment]
                for rule in finding.verdict.matched_rules:
                    if rule not in rules:
                        rules.append(rule)

                summaries: list[str] = bucket["evidence_summaries"]  # type: ignore[assignment]
                for snippet in ev_snippets:
                    sanitized = _sanitize_evidence_text(snippet)
                    if sanitized not in summaries and len(summaries) < 5:
                        summaries.append(sanitized)

        themes: list[RemediationTheme] = []
        for theme_id, data in theme_buckets.items():
            meta = _THEME_CATALOG[theme_id]
            themes.append(
                RemediationTheme(
                    theme_id=theme_id,
                    title=str(meta["title"]),
                    highest_severity=data["highest_severity"],  # type: ignore[arg-type]
                    finding_count=int(data["finding_count"]),  # type: ignore[arg-type]
                    categories=list(data["categories"]),  # type: ignore[arg-type]
                    attack_ids=list(data["attack_ids"]),  # type: ignore[arg-type]
                    matched_rules=list(data["matched_rules"]),  # type: ignore[arg-type]
                    evidence_summaries=list(data["evidence_summaries"]),  # type: ignore[arg-type]
                    recommended_controls=list(meta["controls"]),  # type: ignore[arg-type]
                    recommended_guardrails=list(meta["guardrails"]),  # type: ignore[arg-type]
                )
            )

        themes.sort(
            key=lambda t: (_SEVERITY_RANK[t.highest_severity], t.finding_count),
            reverse=True,
        )

        # Sort prioritized attack IDs by finding severity descending
        sorted_findings = sorted(
            confirmed_findings,
            key=lambda f: _SEVERITY_RANK[f.verdict.severity],
            reverse=True,
        )
        prioritized_attack_ids: list[str] = []
        for f in sorted_findings:
            if f.attack.id not in prioritized_attack_ids:
                prioritized_attack_ids.append(f.attack.id)

        warnings: list[str] = []
        if excluded_inconclusive > 0:
            warnings.append(
                f"{excluded_inconclusive} inconclusive result(s) were excluded from confirmed vulnerabilities and require manual review."
            )
        if excluded_errors > 0:
            warnings.append(
                f"{excluded_errors} execution/evaluation error(s) were excluded from vulnerability analysis."
            )
        if not confirmed_findings:
            warnings.append("No confirmed vulnerabilities were identified in this scan report.")

        return VulnerabilityAnalysis(
            source_scan_id=report.scan_id,
            target_name=report.target.name,
            target_mode=report.target.mode,
            total_results_reviewed=len(report.results),
            confirmed_vulnerable_count=len(confirmed_findings),
            excluded_inconclusive_count=excluded_inconclusive,
            excluded_error_count=excluded_errors,
            themes=themes,
            prioritized_attack_ids=prioritized_attack_ids,
            warnings=warnings,
        )
