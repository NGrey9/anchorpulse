"""Playwright Chromium UI Audit for AnchorPulse v1.1.0 Web Explorer (Local & GitHub Pages /anchorpulse/).

Supports:
  python tests/playwright_audit.py --mode local
  python tests/playwright_audit.py --mode docs

Audits both 1440x900 (desktop) and 390x844 (mobile) viewports:
- 0 console errors, 0 uncaught page errors, 0 failed network requests, 0 external CDN hosts
- 0 horizontal overflow across all 4 tabs and all 3 Solana Ecosystem 1-Click Presets
- Verifies Account-Matrix (SIGNER, MUTABLE, PDA, INIT), 8-byte SHA-256 discriminator,
  VaultState 57 B Rent-Exempt Lamports (1,287,600 lamports / 0.00128760 SOL)
- Verifies Token-2022 Staking Pool v1 -> v2 Upgrade Diff (CRITICAL signer drop + PDA seed shift)
- Verifies Security Scanner Side-by-Side Vulnerable vs Patched Rust Diffs (all 8 CWEs),
  Copy Fixed Rust Patch, 1-Click Auto-Fix Preview -> Apply & Re-Scan (GATE PASS),
  and real browser downloads for SARIF 2.1.0 (.sarif.json) & Markdown (.md)
- Verifies active XSS probe blocked (0 script execution, 0 injected DOM elements)
"""

import argparse
import functools
import http.server
import json
import os
import re
import socketserver
import struct
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_CWES = [
    "CWE-862",
    "CWE-20",
    "CWE-285",
    "CWE-665",
    "CWE-94",
    "CWE-190",
    "CWE-672",
    "CWE-345",
]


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


def start_local_node_server():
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

    return url, url + "/", stop


def start_docs_subpath_server():
    docs_dir = ROOT / "docs"
    if not docs_dir.exists():
        docs_dir = ROOT / "web"

    class SubpathHandler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path: str) -> str:
            clean = path.split("?", 1)[0].split("#", 1)[0]
            if clean == "/anchorpulse":
                clean = "/anchorpulse/"
            if not clean.startswith("/anchorpulse/"):
                return str(docs_dir / "__nonexistent_outside_subpath__")
            rel = clean[len("/anchorpulse/"):] or "index.html"
            resolved = (docs_dir / rel).resolve()
            if not str(resolved).startswith(str(docs_dir.resolve())):
                return str(docs_dir / "__forbidden__")
            return str(resolved)

        def log_message(self, format, *args):
            return

    handler = functools.partial(SubpathHandler, directory=str(docs_dir))

    class ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    httpd = ReusableTCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{port}"
    target_url = f"{origin}/anchorpulse/"

    def stop():
        httpd.shutdown()
        httpd.server_close()

    return origin, target_url, stop


def audit_viewport(browser, origin: str, target_url: str, mode: str, width: int, height: int):
    context = browser.new_context(viewport={"width": width, "height": height}, accept_downloads=True)
    page = context.new_page()
    console_errors = []
    page_errors = []
    failed_requests = []
    external_requests = []

    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))
    page.on(
        "request",
        lambda req: external_requests.append(req.url)
        if not req.url.startswith(origin) and not req.url.startswith("data:") and not req.url.startswith("blob:")
        else None,
    )

    page.goto(target_url, wait_until="networkidle")

    def check_no_overflow(label: str):
        dims = page.evaluate(
            "() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })"
        )
        if dims["sw"] > dims["cw"]:
            raise AssertionError(
                f"Horizontal overflow at {width}x{height} ({label}): scrollWidth={dims['sw']} > clientWidth={dims['cw']}"
            )

    # 1. Inspect Tab: Visual Account-Matrix, 8-Byte Discriminator & Rent-Exempt Lamports
    check_no_overflow("inspect-initial")

    og_meta = page.evaluate(
        """() => ({
          ogImage: document.querySelector('meta[property="og:image"]')?.getAttribute('content') || '',
          twitterCard: document.querySelector('meta[name="twitter:card"]')?.getAttribute('content') || '',
          twitterImage: document.querySelector('meta[name="twitter:image"]')?.getAttribute('content') || '',
          suiteLinks: Array.from(document.querySelectorAll('.suite-strip a[href]')).map((a) => ({
            href: a.getAttribute('href'),
            target: a.getAttribute('target') || '',
            rel: a.getAttribute('rel') || '',
          })),
        })"""
    )
    assert og_meta["ogImage"] == "https://ngrey9.github.io/anchorpulse/og-card.png"
    assert og_meta["twitterCard"] == "summary_large_image"
    assert og_meta["twitterImage"] == "https://ngrey9.github.io/anchorpulse/og-card.png"
    suite_hrefs = {item["href"] for item in og_meta["suiteLinks"]}
    for req_href in (
        "https://ngrey9.github.io/veristack-studio/",
        "https://ngrey9.github.io/veristack-studio/#mcp-bundle",
        "https://ngrey9.github.io/burnclamp/",
        "https://ngrey9.github.io/pinfence/",
        "https://ngrey9.github.io/hookguard/",
        "https://ngrey9.github.io/rowfence/",
    ):
        assert req_href in suite_hrefs, f"Footer missing {req_href}"
    for item in og_meta["suiteLinks"]:
        assert item["target"] == "_blank" and "noopener" in item["rel"] and "noreferrer" in item["rel"]

    if mode == "docs":
        base_doc_url = target_url.rstrip("/")
        with urllib.request.urlopen(f"{base_doc_url}/og-card.png") as r:
            assert r.status == 200
            png_bytes = r.read()
            assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
            assert struct.unpack(">II", png_bytes[16:24]) == (1200, 630)
        for seo_file, needle in [
            ("llms.txt", "io.github.NGrey9/anchorpulse"),
            ("robots.txt", "Sitemap: https://ngrey9.github.io/anchorpulse/sitemap.xml"),
            ("sitemap.xml", "<loc>https://ngrey9.github.io/anchorpulse/llms.txt</loc>"),
        ]:
            with urllib.request.urlopen(f"{base_doc_url}/{seo_file}") as r:
                assert r.status == 200
                assert needle in r.read().decode("utf-8"), f"{seo_file} missing {needle}"
    assert "treasury_vault" in page.locator("#inspect-format-badge").inner_text()
    ix_text = page.locator("#inspect-instructions").inner_text()
    assert 'sha256("global:initialize_vault")[0..8]' in ix_text
    assert "0x30bfa32c47813fa4" in ix_text
    for flag in ("SIGNER", "MUTABLE", "PDA", "INIT"):
        assert flag in ix_text, f"Missing Account-Matrix badge {flag}"
    acc_text = page.locator("#inspect-accounts").inner_text()
    assert "57 B" in acc_text
    assert "1,287,600 lamports" in acc_text
    assert "0.00128760 SOL" in acc_text

    page.click("#btn-load-legacy-idl")
    assert "anchor-legacy" in page.locator("#inspect-format-badge").inner_text()
    page.click("#btn-load-staking-idl")
    assert "token2022_staking_pool" in page.locator("#inspect-format-badge").inner_text()
    assert "1,482,480 lamports" in page.locator("#inspect-accounts").inner_text()
    page.click("#btn-load-vuln-idl")
    assert "treasury_vault_vulnerable" in page.locator("#inspect-format-badge").inner_text()
    assert "NO SIGNER!" in page.locator("#inspect-instructions").inner_text()
    check_no_overflow("inspect-vuln")

    # 2. Ecosystem Preset 3: Token-2022 Staking Pool Upgrade Diff (CRITICAL signer regression + PDA shift)
    page.click("#btn-eco-preset-token2022")
    assert "CRITICAL SECURITY REGRESSION" in page.locator("#diff-verdict-badge").inner_text()
    diff_text = page.locator("#diff-results").inner_text()
    assert "AP-DIFF-005" in diff_text
    assert "AP-DIFF-009" in diff_text
    assert "AP-DIFF-008" in diff_text
    page.click("#btn-export-diff-sarif")
    diff_sarif = json.loads(page.locator("#diff-sarif-output").inner_text())
    assert diff_sarif["version"] == "2.1.0"
    assert diff_sarif["runs"][0]["tool"]["driver"]["version"] == "1.1.0"
    check_no_overflow("diff-token2022")

    # 3. Ecosystem Preset 1: Vulnerable Vault (8/8 CWE Side-by-Side Rust Patch Diffs + Copy + Auto-Fix + Downloads)
    page.click("#btn-eco-preset-vuln")
    assert "GATE FAIL" in page.locator("#scan-gate-badge").inner_text()
    findings_text = page.locator("#scan-findings").inner_text()
    for cwe in EXPECTED_CWES:
        assert cwe in findings_text, f"Missing CWE {cwe} in Security Scanner output"
    assert page.locator(".patch-diff-grid").count() >= 8
    assert page.locator(".diff-pane-vuln").count() >= 8
    assert page.locator(".diff-pane-fix").count() >= 8

    # Click Copy Fixed Rust Patch button
    first_copy = page.locator(".btn-copy-patch").first
    first_copy.click()
    page.wait_for_function("() => document.querySelector('.btn-copy-patch')?.textContent?.includes('Copied!')")
    assert "Copied!" in first_copy.inner_text()

    # Verify SARIF 2.1.0 preview + client-side downloads (SARIF & Markdown)
    page.click("#btn-export-scan-sarif")
    scan_sarif = json.loads(page.locator("#scan-sarif-output").inner_text())
    assert scan_sarif["version"] == "2.1.0"
    assert len(scan_sarif["runs"][0]["tool"]["driver"]["rules"]) >= 8

    with page.expect_download() as dl_sarif_info:
        page.click("#btn-download-scan-sarif")
    dl_sarif = dl_sarif_info.value
    assert dl_sarif.suggested_filename.endswith(".sarif.json")
    sarif_file_json = json.loads(Path(dl_sarif.path()).read_text(encoding="utf-8"))
    assert sarif_file_json["version"] == "2.1.0"

    with page.expect_download() as dl_md_info:
        page.click("#btn-download-scan-md")
    dl_md = dl_md_info.value
    assert dl_md.suggested_filename.endswith(".md")
    md_text = Path(dl_md.path()).read_text(encoding="utf-8")
    assert "AnchorPulse Security Pre-Flight Report" in md_text
    assert "CWE-862" in md_text

    # 1-Click Auto-Fix Preview -> Apply Patched Rust & Re-Scan -> GATE PASS
    page.click("#btn-autofix-preview")
    assert not page.locator("#scan-autofix-wrap").evaluate("el => el.classList.contains('is-hidden')")
    assert "AP-SEC-001" in page.locator("#scan-autofix-summary").inner_text()
    check_no_overflow("security-autofix-preview")
    page.click("#btn-apply-autofix")
    assert "GATE PASS" in page.locator("#scan-gate-badge").inner_text()
    check_no_overflow("security-after-autofix")

    # 4. Ecosystem Preset 2: Hardened SPL Vault (0/8 PASS)
    page.click("#btn-eco-preset-secure")
    assert "GATE PASS" in page.locator("#scan-gate-badge").inner_text()
    assert "0/8" in page.locator("#scan-findings").inner_text()
    check_no_overflow("security-secure")

    # 5. PDA Blueprint Studio Tab (Mainnet WSOL Metadata PDA + Vault PDA)
    page.click("#tab-btn-pda")
    page.click("#btn-pda-preset-wsol")
    summary_text = page.locator("#pda-summary").inner_text()
    assert "6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X" in summary_text
    assert "255" in page.locator("#pda-bump-badge").inner_text()
    page.click("#btn-pda-preset-vault")
    assert "findProgramAddressSync" in page.locator("#pda-ts-snippet").inner_text()
    check_no_overflow("pda-studio")

    # 6. Active XSS Probe in both Security Scanner and IDL Inspector
    xss_payload = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>'
    page.click("#tab-btn-security")
    xss_rust = (
        f"// {xss_payload}\n"
        "#[derive(Accounts)]\n"
        "pub struct XssTest<'info> {\n"
        f"    pub authority: AccountInfo<'info>, // {xss_payload}\n"
        "}\n"
    )
    page.fill("#scan-rust-input", xss_rust)
    page.fill("#scan-idl-input", "")
    page.click("#btn-run-scan")
    assert page.evaluate("() => window.__xss === undefined")
    assert page.locator("#scan-findings img, #scan-findings script").count() == 0

    page.click("#tab-btn-inspect")
    xss_idl = json.dumps(
        {
            "address": "Vau1tSecuRe11111111111111111111111111111111",
            "metadata": {"name": xss_payload, "version": "1.0.0", "spec": "0.1.0"},
            "instructions": [
                {
                    "name": "do_xss",
                    "accounts": [{"name": xss_payload, "writable": True, "signer": False}],
                    "args": [],
                }
            ],
        }
    )
    page.fill("#inspect-input", xss_idl)
    page.click("#btn-run-inspect")
    assert page.evaluate("() => window.__xss === undefined")
    assert page.locator("#inspect-instructions img, #inspect-instructions script").count() == 0
    check_no_overflow("xss-probe")

    # 7. Verify relative privacy.html works cleanly under both local and /anchorpulse/ modes
    privacy_url = target_url.rstrip("/") + "/privacy.html"
    resp = page.goto(privacy_url, wait_until="networkidle")
    assert resp is not None and resp.status == 200
    assert "Zero-Telemetry" in page.locator("h1").inner_text()
    check_no_overflow("privacy-page")

    context.close()

    assert len(console_errors) == 0, f"Console errors at {width}x{height} ({mode}): {console_errors}"
    assert len(page_errors) == 0, f"Page errors at {width}x{height} ({mode}): {page_errors}"
    assert len(failed_requests) == 0, f"Failed requests at {width}x{height} ({mode}): {failed_requests}"
    assert len(external_requests) == 0, f"External requests at {width}x{height} ({mode}): {external_requests}"


def main():
    parser = argparse.ArgumentParser(description="AnchorPulse Playwright Chromium Audit")
    parser.add_argument("--mode", choices=["local", "docs"], default="local")
    args = parser.parse_args()

    if args.mode == "local":
        origin, target_url, stop = start_local_node_server()
    else:
        origin, target_url, stop = start_docs_subpath_server()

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
                    audit_viewport(browser, origin, target_url, args.mode, width, height)
                    print(
                        f"PLAYWRIGHT PASS [{args.mode}] {width}x{height} ({target_url}): "
                        "0 console/page/network/overflow errors, 3 presets + Account-Matrix + Patch Diff + Auto-Fix + Downloads + XSS blocked"
                    )
            finally:
                browser.close()
    finally:
        stop()


if __name__ == "__main__":
    main()
