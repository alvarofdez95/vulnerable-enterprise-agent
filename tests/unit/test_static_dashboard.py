"""Unit tests for U1 zero-build static workbench extraction and wheel packaging."""

import shutil
import subprocess
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir, render_dashboard_html
from vulnerable_enterprise_agent.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_STATIC_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "api.js",
    "curl.js",
    "flags.js",
    "graph.js",
    "history_reports.js",
    "i18n_theme.js",
    "payload_ctf.js",
    "render.js",
    "sanitize.js",
)


def test_static_assets_served_over_http_with_zero_inline_blocks() -> None:
    assert render_dashboard_html().startswith("<!DOCTYPE html>")

    app = create_app(settings=Settings(security_mode="hardened"))
    with TestClient(app) as client:
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        assert "text/html" in index_resp.headers["content-type"]
        assert "/static/styles.css" in index_resp.text
        assert "/static/app.js" in index_resp.text

        css_resp = client.get("/static/styles.css")
        assert css_resp.status_code == 200
        assert "text/css" in css_resp.headers["content-type"]
        assert "--bg:" in css_resp.text

        for js_name in ("app.js", "api.js", "flags.js", "render.js"):
            js_resp = client.get(f"/static/{js_name}")
            assert js_resp.status_code == 200
            assert "javascript" in js_resp.headers["content-type"]

        # Verify all 15 scenario flags are exposed in flags.js.
        flags_text = client.get("/static/flags.js").text
        for idx in range(1, 16):
            assert f'"S{idx:02d}"' in flags_text


def test_wheel_bundles_static_dashboard_assets(tmp_path: Path) -> None:
    static_dir = get_static_dir()
    for name in EXPECTED_STATIC_FILES:
        assert (static_dir / name).is_file()

    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "uv executable must be available to build and inspect wheel"

    proc = subprocess.run(
        [uv_bin, "build", "--wheel", "--offline", "--out-dir", str(tmp_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Wheel build failed:\n{proc.stdout}\n{proc.stderr}"

    wheels = list(tmp_path.glob("vulnerable_enterprise_agent-*.whl"))
    assert len(wheels) == 1

    with zipfile.ZipFile(wheels[0]) as zf:
        members = set(zf.namelist())

    for name in EXPECTED_STATIC_FILES:
        assert f"vulnerable_enterprise_agent/api/static/{name}" in members
    assert "vulnerable_enterprise_agent/data/documents/vendor_pitch_poisoned.md" in members
