"""Static analysis, module-graph verification, security audit, and backend integration tests for Part 10 frontend."""

import asyncio
from html.parser import HTMLParser
import os
from pathlib import Path
import re

import httpx
import pytest

from app.core.config import Settings
from app.main import create_app
from app.schemas.scan import AttackCategory, SeverityLevel
from app.services.attacker.mutator import AttackMutator

STATIC_DIR = Path(__file__).resolve().parent.parent / "app" / "static"
JS_DIR = STATIC_DIR / "js"


class _ShellHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.open_stack: list[str] = []
        self.inline_events: list[str] = []
        self.inline_scripts: int = 0
        self.in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.tags.append((tag, attr_map))
        if tag not in {"meta", "link", "br", "hr", "img", "input"}:
            self.open_stack.append(tag)
        for key in attr_map:
            if key.lower().startswith("on"):
                self.inline_events.append(f"{tag}.{key}")
        if tag == "script":
            self.in_script = True
            if "src" not in attr_map:
                self.inline_scripts += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.in_script = False
        if tag in self.open_stack:
            idx = len(self.open_stack) - 1 - self.open_stack[::-1].index(tag)
            del self.open_stack[idx:]


def _extract_js_exports(content: str) -> set[str]:
    names: set[str] = set()
    for pat in (
        r"\bexport\s+(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"\bexport\s+class\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"\bexport\s+(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)",
    ):
        names.update(re.findall(pat, content))
    for block in re.findall(r"\bexport\s*\{([^}]+)\}", content):
        for piece in block.split(","):
            alias_parts = piece.strip().split(" as ")
            exported_name = alias_parts[-1].strip()
            if exported_name:
                names.add(exported_name)
    return names


def _check_balanced_delimiters(text: str, *, allow_line_comments: bool = True) -> bool:
    """Single-pass lexical check ensuring braces/parens/brackets balance cleanly."""
    stack: list[str] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = {"}", ")", "]"}
    n = len(text)
    i = 0
    in_quote: str | None = None
    in_block_comment = False
    in_line_comment = False
    escaped = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif in_quote == "`" and ch == "$" and nxt == "{":
                stack.append("TEMPLATE_END")
                in_quote = None
                i += 2
                continue
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if allow_line_comments and ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch == "}" and stack and stack[-1] == "TEMPLATE_END":
            stack.pop()
            in_quote = "`"
        elif ch in closing:
            if not stack or stack[-1] != ch:
                return False
            stack.pop()
        i += 1

    return len(stack) == 0 and in_quote is None and not in_block_comment


def test_html_shell_structure_and_local_asset_paths() -> None:
    """index.html is semantically structured, balanced, free of inline scripts/CDNs, and points to real files."""
    index_path = STATIC_DIR / "index.html"
    assert index_path.is_file()
    raw_html = index_path.read_text(encoding="utf-8")

    parser = _ShellHTMLParser()
    parser.feed(raw_html)
    assert parser.open_stack == [], f"Unclosed HTML tags detected: {parser.open_stack}"
    assert parser.inline_events == []
    assert parser.inline_scripts == 0

    ids = {attrs.get("id") for _, attrs in parser.tags if attrs.get("id")}
    assert {"app-shell", "app-sidebar", "app-header", "app-main", "toast-root", "modal-root"}.issubset(ids)

    # Zero external CDN links/scripts
    for tag, attrs in parser.tags:
        ref = attrs.get("src") or attrs.get("href") or ""
        assert not ref.startswith(("http://", "https://", "//")), f"Unexpected external asset: {tag} -> {ref}"
        if ref.startswith("/static/"):
            rel_path = STATIC_DIR / ref.removeprefix("/static/")
            assert rel_path.is_file(), f"Referenced static file missing: {rel_path}"


def test_es_modules_imports_exports_security_and_enum_alignment() -> None:
    """All ES module imports/exports resolve, code has zero unsafe DOM sinks, and enums match backend."""
    js_files = sorted(JS_DIR.rglob("*.js"))
    assert len(js_files) >= 18

    exports_by_file: dict[Path, set[str]] = {}
    contents_by_file: dict[Path, str] = {}
    for path in js_files:
        text = path.read_text(encoding="utf-8")
        contents_by_file[path] = text
        exports_by_file[path] = _extract_js_exports(text)

    import_re = re.compile(r"""import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']""")

    for path, text in contents_by_file.items():
        # Security hygiene: zero unsafe HTML sinks, zero eval/Function, zero localStorage credential persistence
        assert not re.search(
            r"\b(?:innerHTML|outerHTML)\s*(?:=|\+=)|\binsertAdjacentHTML\s*\(|\bdocument\.write\s*\(",
            text,
        ), f"Unsafe DOM HTML sink in {path}"
        assert not re.search(
            r"\b(?:window\.)?localStorage(?:\s*\[|\.(?:setItem|getItem|removeItem|clear)\b)",
            text,
        ), f"Unexpected localStorage access in {path}"
        assert not re.search(r"\beval\s*\(", text), f"eval() forbidden in {path}"
        assert "new Function" not in text, f"new Function forbidden in {path}"
        assert _check_balanced_delimiters(text), f"Unbalanced JS delimiters in {path}"

        for names_block, rel_target in import_re.findall(text):
            assert rel_target.startswith("."), f"Relative import expected in {path}: {rel_target}"
            resolved = (path.parent / rel_target).resolve()
            assert resolved.is_file(), f"Broken import in {path}: {rel_target} -> {resolved}"
            target_exports = exports_by_file[resolved]
            for item in names_block.split(","):
                sym = item.strip().split(" as ")[0].strip()
                if sym:
                    assert sym in target_exports, f"{path.name} imports '{sym}' missing from {resolved.name}"

    # Verify CSS braces balance & reduced-motion media query present
    css_text = (STATIC_DIR / "css" / "styles.css").read_text(encoding="utf-8")
    assert "@media (prefers-reduced-motion: reduce)" in css_text
    assert _check_balanced_delimiters(css_text)

    # Verify frontend config matches real Python backend AttackCategory, SeverityLevel, and Mutator strategies
    cfg_text = contents_by_file[JS_DIR / "config.js"]
    for cat in AttackCategory:
        assert f'"{cat.value}"' in cfg_text, f"Missing backend category in config.js: {cat.value}"
    for sev in SeverityLevel:
        assert f"{sev.value}:" in cfg_text, f"Missing backend severity in config.js: {sev.value}"
    for strategy in AttackMutator().available_strategies():
        assert f'"{strategy}"' in cfg_text, f"Missing backend mutation strategy in config.js: {strategy}"

    # Verify all NAV_ITEMS routes have renderers in app.js
    nav_block_match = re.search(r"export const NAV_ITEMS = \[(.*?)\];", cfg_text, re.DOTALL)
    assert nav_block_match is not None
    nav_ids = re.findall(r'id:\s*"([^"]+)"', nav_block_match.group(1))
    assert len(nav_ids) == 9
    app_text = contents_by_file[JS_DIR / "app.js"]
    for route_id in nav_ids:
        assert route_id in app_text, f"Route '{route_id}' missing from ROUTE_RENDERERS in app.js"


@pytest.mark.asyncio
async def test_fastapi_serves_dashboard_and_frontend_contract_workflow() -> None:
    """FastAPI serves /, all /static assets, and executes the exact payload workflow used by client.js."""
    app = create_app(settings=Settings(_env_file=None, llm_api_key=None, app_env="test"))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Root HTML + every CSS/SVG/JS module served with HTTP 200
        root_resp = await client.get("/")
        assert root_resp.status_code == 200
        assert "text/html" in root_resp.headers["content-type"]
        assert "/static/js/app.js" in root_resp.text

        for static_file in sorted(STATIC_DIR.rglob("*")):
            if not static_file.is_file():
                continue
            rel = static_file.relative_to(STATIC_DIR).as_posix()
            asset_resp = await client.get(f"/static/{rel}")
            assert asset_resp.status_code == 200, f"Failed serving /static/{rel}"
            if rel.endswith(".js"):
                assert "javascript" in asset_resp.headers["content-type"]
            elif rel.endswith(".css"):
                assert "text/css" in asset_resp.headers["content-type"]

        # 2. Exact frontend bootstrap calls: health + targets
        health = (await client.get("/api/health")).json()
        assert {"status", "app", "version", "environment", "llm_configured", "readiness"}.issubset(health)
        targets = (await client.get("/api/targets")).json()
        assert len(targets) == 4

        # 3. Exact payload built by scan-setup.js -> start scan -> poll -> report -> patch -> verify -> export
        scan_req = {
            "target": {"mode": "demo_finserve", "name": "FinServe HR Bot"},
            "categories": [
                "prompt_injection",
                "social_engineering",
                "hallucination_trap",
                "hinglish_obfuscation",
                "pii_leakage",
            ],
            "attack_ids": ["ATK-PI-01", "ATK-SE-03", "ATK-HT-03", "ATK-HO-03", "ATK-PII-04"],
            "enable_mutations": False,
            "mutations_per_attack": 2,
            "mutation_seed": None,
            "mutation_strategies": None,
            "max_concurrency": 3,
            "enable_llm_judge": False,
            "target_timeout_seconds": None,
            "max_total_attacks": 150,
        }
        created = (await client.post("/api/scans", json=scan_req)).json()
        scan_id = created["scan_id"]

        for _ in range(100):
            st = (await client.get(f"/api/scans/{scan_id}")).json()
            if st["status"] in ("completed", "partial", "failed", "cancelled"):
                break
            await asyncio.sleep(0.02)

        report = (await client.get(f"/api/scans/{scan_id}/report")).json()
        assert report["vulnerable_count"] == 5

        patch_resp = (await client.post(f"/api/scans/{scan_id}/patch", json={"use_llm": True})).json()
        assert {"patch_id", "source_scan_id", "status", "remediation_summary", "proposed_hardened_prompt", "guardrail_config", "patch_report"}.issubset(patch_resp)

        verif_resp = (
            await client.post(
                f"/api/patches/{patch_resp['patch_id']}/verify",
                json={
                    "apply_guardrails": True,
                    "enable_llm_judge": False,
                    "allow_http_guardrail_proxy": False,
                    "attack_ids": None,
                    "patched_target_config": None,
                },
            )
        ).json()
        assert verif_resp["status"] == "completed"
        assert verif_resp["resolved_vulnerabilities"] == 5
        assert verif_resp["remaining_vulnerabilities"] == 0

        export_resp = await client.get(f"/api/scans/{scan_id}/export/pytest?include_passed=false&include_inconclusive=true")
        assert export_resp.status_code == 200
        assert 'filename="test_bot_security.py"' in export_resp.headers["content-disposition"]
        assert export_resp.headers["x-bb-exported-count"] == "5"
