"""Static validation tests for the zero-build StrataCut UI."""

import re
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
REQUIRED_FILES = ("index.html", "styles.css", "app.js")


def test_ui_files_exist_and_under_size_budget() -> None:
    total_bytes = 0
    for name in REQUIRED_FILES:
        path = UI_DIR / name
        assert path.is_file(), f"Missing UI file: {path}"
        total_bytes += path.stat().st_size
    assert total_bytes < 150 * 1024, f"UI bundle exceeds 150 KB: {total_bytes} bytes"


def test_ui_references_all_locked_api_endpoints() -> None:
    js = (UI_DIR / "app.js").read_text(encoding="utf-8")
    for token in ("/api/scenarios", "/api/scans", "/graph", "/findings", "/synthesize"):
        assert token in js, f"Missing API endpoint reference in app.js: {token}"


def test_ui_zero_external_cdn_dependencies() -> None:
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    css = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    js = (UI_DIR / "app.js").read_text(encoding="utf-8")
    combined = html + "\n" + css + "\n" + js

    assert not re.search(r"https?://", combined), "UI must not depend on external CDN URLs"
    assert "<script type=\"module\" src=\"/ui/app.js\"></script>" in html
    assert "<link rel=\"stylesheet\" href=\"/ui/styles.css\" />" in html
    # Ensure no inline <script> blocks with raw code.
    inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, flags=re.S)
    assert not any(body.strip() for body in inline_scripts), "Unexpected inline script block"


def test_ui_contains_core_workspace_controls() -> None:
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    for marker in (
        'id="theme-toggle"',
        'id="scenario-list"',
        'id="policy-graph"',
        'id="synthesize-btn"',
        'id="view-before"',
        'id="view-after"',
        'id="findings-tbody"',
        'id="diffs-container"',
        'id="flows-tbody"',
    ):
        assert marker in html, f"Missing required UI control: {marker}"
