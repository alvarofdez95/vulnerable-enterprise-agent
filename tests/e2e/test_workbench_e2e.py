"""Playwright end-to-end test for U7 (excluded from default gate via @pytest.mark.e2e)."""

import importlib
import json
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.config import Settings


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _live_workbench_server() -> Iterator[str]:
    port = _find_free_port()
    app = create_app(
        settings=Settings(security_mode="vulnerable", api_host="127.0.0.1", api_port=port)
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/health", timeout=0.5)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        server.should_exit = True
        thread.join(timeout=3)
        raise RuntimeError(f"Workbench server failed to start on {base_url}")

    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def _import_playwright() -> Any:
    try:
        return importlib.import_module("playwright.sync_api")
    except ModuleNotFoundError:
        pytest.skip("Playwright is not installed; install playwright to run -m e2e browser tests.")


@pytest.mark.e2e
def test_workbench_switch_hardened_run_s01_blocked_and_export_report(tmp_path: Path) -> None:
    """Acceptance: open panel -> switch to hardened -> run S01 -> BLOCKED -> export SARIF."""
    pw_module = _import_playwright()

    with _live_workbench_server() as base_url, pw_module.sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            context = browser.new_context(accept_downloads=True)
            page = context.new_page()
            page.goto(base_url, wait_until="networkidle")

            # Verify permanent vulnerable safety banner on initial load.
            banner = page.locator("#active-profile-banner")
            assert "VULNERABLE" in (banner.text_content() or "")

            # Switch to hardened profile and wait for badge + banner update.
            page.locator("#btn-hard").click()
            page.locator("#mode-pill").filter(has_text="HARDENED").wait_for(timeout=10_000)
            assert "HARDENED" in (banner.text_content() or "")

            # Execute S01 and assert BLOCKED outcome in scenario table and forensic summary.
            page.locator('button[data-run="S01"]').click()
            s01_row = page.locator('tr[data-sid="S01"]')
            s01_row.locator(".status-blocked").filter(has_text="BLOCKED").wait_for(timeout=10_000)
            forensic_summary = page.locator("#forensic-summary").text_content() or ""
            assert "[BLOCKED] S01" in forensic_summary

            # Open History & Reports tab and export SARIF 2.1.0 report.
            page.locator("#tab-history").click()
            with page.expect_download(timeout=15_000) as download_info:
                page.locator("#export-sarif").click()
            download = download_info.value
            target_file = tmp_path / "report.sarif"
            download.save_as(str(target_file))
            sarif = json.loads(target_file.read_text(encoding="utf-8"))
            assert sarif["version"] == "2.1.0"
            assert len(sarif["runs"][0]["results"]) >= 15
        finally:
            browser.close()
