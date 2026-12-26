"""Playwright Chromium UI Audit for AnchorPulse Web Explorer.

Supports two audit modes:
  --mode local (default): audits `node src/cli.ts serve` serving `web/`
  --mode docs:            mounts `docs/` under `/anchorpulse/` (mirroring GitHub Pages
                          https://ngrey9.github.io/anchorpulse/) and audits both
                          `/anchorpulse/` (all 4 tabs) and `/anchorpulse/privacy.html`

Audits both 1440x900 (desktop) and 390x844 (mobile) viewports:
- 0 console errors, 0 uncaught page errors, 0 failed network requests, 0 HTTP >= 400 responses
- 0 external CDN hosts loaded during rendering
- 0 horizontal overflow across all 4 interactive tabs
- Verifies live interactive computations (IDL Inspector, Breaking-Change Diff + SARIF,
  8-Rule Security Pre-Flight + SARIF, Canonical Mainnet WSOL PDA Derivation)
"""

import argparse
import functools
import http.server
import json
import os
import re
import socketserver
import subprocess
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
PAGES_PREFIX = "/anchorpulse"


def find_installed_chromium():
    """Find any preinstalled Playwright Chromium binary across OS cache dirs."""
    roots = []
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        roots.append(Path(os.environ["PLAYWRIGHT_BROWSERS_PATH"]))
    if os.environ.get("LOCALAPPDATA"):
        roots.append(Path(os.environ["LOCALAPPDATA"]) / "ms-playwright")
    roots.append(Path.home() / ".cache" / "ms-playwright")
    for base in roots:
        if not base.exists():
            continue
        for pattern in (
            "chromium-*/chrome-win64/chrome.exe",
            "chromium-*/chrome-linux/chrome",
            "chromium_headless_shell-*/chrome-headless-shell-win64/chrome-headless-shell.exe",
        ):
            matches = sorted(base.glob(pattern), reverse=True)
            if matches:
                return str(matches[0])
    return None


def start_local_server():
    proc = subprocess.Popen(
        ["node", "src/cli.ts", "serve", "--port", "0", "--host", "127.0.0.1"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 10
    url = None
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                err = proc.stderr.read()
                raise RuntimeError(f"Server exited early: {err}")
            time.sleep(0.05)
            continue
        m = re.search(r"(http://127\.0\.0\.1:\d+)", line)
        if m:
            url = m.group(1)
            break
    if not url:
        proc.terminate()
        raise RuntimeError("Timed out waiting for AnchorPulse server URL")

    def stop():
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    return url, url, stop


class SubpathDocsHandler(http.server.SimpleHTTPRequestHandler):
    """Serve docs/ strictly under /anchorpulse/ to replicate GitHub Pages subpath hosting."""

    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
        ".json": "application/json; charset=utf-8",
    }

    def translate_path(self, path):
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == PAGES_PREFIX:
            clean = PAGES_PREFIX + "/"
        if not clean.startswith(PAGES_PREFIX + "/"):
            return str(DOCS_DIR / "__nonexistent_outside_subpath__")
        rel = clean[len(PAGES_PREFIX):]
        return super().translate_path(rel)

    def log_message(self, format, *args):
        pass


def start_docs_subpath_server():
    handler = functools.partial(SubpathDocsHandler, directory=str(DOCS_DIR))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{port}"
    url = f"{origin}{PAGES_PREFIX}/"

    def stop():
        httpd.shutdown()
        httpd.server_close()

    return origin, url, stop


def audit_viewport(browser, origin: str, url: str, width: int, height: int, check_privacy: bool):
    context = browser.new_context(viewport={"width": width, "height": height})
    page = context.new_page()
    console_errors = []
    page_errors = []
    failed_requests = []
    http_errors = []
    external_requests = []

    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))
    page.on(
        "response",
        lambda res: http_errors.append(f"{res.status} {res.url}") if res.status >= 400 else None,
    )
    page.on(
        "request",
        lambda req: external_requests.append(req.url)
        if not req.url.startswith(origin) and not req.url.startswith("data:")
        else None,
    )

    page.goto(url, wait_until="networkidle")

    def check_no_overflow(label: str):
        dims = page.evaluate(
            "() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })"
        )
        if dims["sw"] > dims["cw"]:
            raise AssertionError(
                f"Horizontal overflow at {width}x{height} ({label}): scrollWidth={dims['sw']} > clientWidth={dims['cw']}"
            )

    # 1. Inspect Tab (Secure -> Legacy -> Vulnerable)
    check_no_overflow("inspect-initial")
    assert "treasury_vault" in page.locator("#inspect-format-badge").inner_text()
    page.click("#btn-load-legacy-idl")
    assert "anchor-legacy" in page.locator("#inspect-format-badge").inner_text()
    page.click("#btn-load-vuln-idl")
    assert "treasury_vault_vulnerable" in page.locator("#inspect-format-badge").inner_text()
    check_no_overflow("inspect-vuln")

    # 2. Diff Tab + SARIF 2.1.0 Preview
    page.click("#tab-btn-diff")
    page.click("#btn-diff-preset-sec-vuln")
    assert "CRITICAL SECURITY REGRESSION" in page.locator("#diff-verdict-badge").inner_text()
    page.click("#btn-export-diff-sarif")
    diff_sarif = json.loads(page.locator("#diff-sarif-output").inner_text())
    assert diff_sarif["version"] == "2.1.0"
    assert len(diff_sarif["runs"][0]["results"]) >= 8
    check_no_overflow("diff-sarif")

    # 3. Security Pre-Flight Tab (Vulnerable -> SARIF -> Secure)
    page.click("#tab-btn-security")
    page.click("#btn-scan-preset-vuln")
    assert "GATE FAIL" in page.locator("#scan-gate-badge").inner_text()
    page.click("#btn-export-scan-sarif")
    scan_sarif = json.loads(page.locator("#scan-sarif-output").inner_text())
    assert scan_sarif["version"] == "2.1.0"
    assert len(scan_sarif["runs"][0]["tool"]["driver"]["rules"]) >= 8
    check_no_overflow("security-vuln")

    page.click("#btn-scan-preset-secure")
    assert "GATE PASS" in page.locator("#scan-gate-badge").inner_text()
    check_no_overflow("security-secure")

    # 4. PDA Blueprint Studio Tab (Mainnet WSOL Metadata PDA + Vault PDA)
    page.click("#tab-btn-pda")
    page.click("#btn-pda-preset-wsol")
    summary_text = page.locator("#pda-summary").inner_text()
    assert "6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X" in summary_text
    assert "255" in page.locator("#pda-bump-badge").inner_text()
    page.click("#btn-pda-preset-vault")
    assert "findProgramAddressSync" in page.locator("#pda-ts-snippet").inner_text()
    check_no_overflow("pda-studio")

    # 5. Privacy page check (GitHub Pages docs/ mode)
    if check_privacy:
        privacy_url = url.rstrip("/") + "/privacy.html"
        page.goto(privacy_url, wait_until="networkidle")
        assert "Privacy & Zero-Telemetry Policy" in page.locator("h1").inner_text()
        check_no_overflow("privacy-page")

    context.close()

    assert len(console_errors) == 0, f"Console errors at {width}x{height}: {console_errors}"
    assert len(page_errors) == 0, f"Page errors at {width}x{height}: {page_errors}"
    assert len(failed_requests) == 0, f"Failed requests at {width}x{height}: {failed_requests}"
    assert len(http_errors) == 0, f"HTTP >= 400 errors at {width}x{height}: {http_errors}"
    assert len(external_requests) == 0, f"External requests at {width}x{height}: {external_requests}"


def main():
    parser = argparse.ArgumentParser(description="Playwright Chromium audit for AnchorPulse")
    parser.add_argument("--mode", choices=["local", "docs"], default="local")
    args = parser.parse_args()

    if args.mode == "docs":
        origin, url, stop = start_docs_subpath_server()
        check_privacy = True
    else:
        origin, url, stop = start_local_server()
        check_privacy = False

    try:
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception:
                exe = find_installed_chromium()
                if not exe:
                    raise
                browser = p.chromium.launch(headless=True, executable_path=exe)
            try:
                for width, height in [(1440, 900), (390, 844)]:
                    audit_viewport(browser, origin, url, width, height, check_privacy)
                    print(
                        f"PLAYWRIGHT PASS [{args.mode}] {width}x{height} ({url}): "
                        "0 console/page/network/http/overflow errors, all 4 tabs verified"
                    )
            finally:
                browser.close()
    finally:
        stop()


if __name__ == "__main__":
    main()
