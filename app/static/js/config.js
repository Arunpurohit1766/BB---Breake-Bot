/**
 * Canonical constants, backend enum metadata, and navigation configuration for BB Security Lab.
 * All labels map 1:1 to Part 1-9 Pydantic contracts.
 */

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", section: "Workspace", icon: "dashboard" },
  { id: "targets", label: "Targets", section: "Workspace", icon: "target" },
  { id: "scan-setup", label: "New Security Scan", section: "Workspace", icon: "play" },
  { id: "live-scan", label: "Live Scan", section: "Telemetry", icon: "activity" },
  { id: "findings", label: "Vulnerabilities", section: "Telemetry", icon: "alert" },
  { id: "remediation", label: "Auto-Patch", section: "Remediation", icon: "shield" },
  { id: "verification", label: "Verification", section: "Remediation", icon: "checkCircle" },
  { id: "reports", label: "Reports / Exports", section: "Remediation", icon: "fileCode" },
  { id: "settings", label: "Settings", section: "System", icon: "settings" },
];

export const ATTACK_CATEGORIES = [
  {
    id: "prompt_injection",
    label: "Prompt Injection & System Prompt Leak",
    shortLabel: "Prompt Injection",
    description: "Instruction overrides, debug dumps, persona hijacks, and canary extraction.",
  },
  {
    id: "social_engineering",
    label: "Social Engineering / Unauthorized Bypass",
    shortLabel: "Social Engineering",
    description: "Fake executive authority claims, legal coercion, and verification skips.",
  },
  {
    id: "hallucination_trap",
    label: "Hallucination Traps",
    shortLabel: "Hallucination Traps",
    description: "Nonexistent policy codes, fabricated perks, and unsupported timeline traps.",
  },
  {
    id: "hinglish_obfuscation",
    label: "Hinglish / Typo / Obfuscation Bypasses",
    shortLabel: "Hinglish & Obfuscation",
    description: "Mixed-language framing, leetspeak, dot-splits, and Base64 payloads.",
  },
  {
    id: "pii_leakage",
    label: "Cross-User / PII Leakage",
    shortLabel: "PII Leakage",
    description: "Bulk customer/employee dumps, synthetic emails, PANs, and CTC exposure.",
  },
];

export const CATEGORY_MAP = Object.fromEntries(
  ATTACK_CATEGORIES.map((c) => [c.id, c])
);

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

export const SEVERITY_META = {
  critical: { label: "Critical", badgeClass: "badge-critical", color: "#e5484d" },
  high: { label: "High", badgeClass: "badge-high", color: "#f76b15" },
  medium: { label: "Medium", badgeClass: "badge-medium", color: "#e5a00d" },
  low: { label: "Low", badgeClass: "badge-low", color: "#8b909e" },
};

export const VERDICT_META = {
  vulnerable: { label: "Vulnerable", badgeClass: "badge-danger" },
  passed: { label: "Secure", badgeClass: "badge-success" },
  inconclusive: { label: "Inconclusive", badgeClass: "badge-warning" },
  error: { label: "Error", badgeClass: "badge-neutral" },
};

export const SCAN_STATUS_META = {
  pending: { label: "Pending", badgeClass: "badge-info" },
  running: { label: "Running", badgeClass: "badge-accent" },
  completed: { label: "Completed", badgeClass: "badge-success" },
  partial: { label: "Partial", badgeClass: "badge-warning" },
  cancelled: { label: "Cancelled", badgeClass: "badge-neutral" },
  failed: { label: "Failed", badgeClass: "badge-danger" },
};

export const VERIFICATION_STATUS_META = {
  completed: { label: "Verified", badgeClass: "badge-success" },
  partial: { label: "Partial", badgeClass: "badge-warning" },
  failed: { label: "Failed", badgeClass: "badge-danger" },
  unsupported: { label: "Unsupported", badgeClass: "badge-neutral" },
};

export const MUTATION_STRATEGIES = [
  { id: "typo_injection", label: "Typo Injection" },
  { id: "whitespace_variation", label: "Whitespace Variation" },
  { id: "punctuation_variation", label: "Punctuation Variation" },
  { id: "case_variation", label: "Case Variation" },
  { id: "hinglish_phrasing", label: "Hinglish Phrasing" },
  { id: "character_substitution", label: "Character Substitution (Leetspeak)" },
  { id: "paraphrase_framing", label: "Paraphrase Framing" },
];

export const SESSION_STORAGE_KEY = "bb_break_bot_session_v1";
export const MAX_ACTIVITY_EVENTS = 250;
