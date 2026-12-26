# Changelog

All notable changes to **AnchorPulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-26

### Added
- **Interactive Before/After Rust Security Patch Diff Viewer & 1-Click Auto-Fix Preview (`src/core/security-scanner.ts`, `web/`, `docs/`):**
  - Every finding across all 8 rules (`AP-SEC-001..AP-SEC-008`, 100% CWE parity across Node core, Browser engine, SARIF 2.1.0, and Markdown) renders a **Side-by-Side Vulnerable vs Patched Rust Snippet** with a 1-click **Copy Fixed Rust Patch** button.
  - Added deterministic **`generateAutoFixPreview()`** and in-browser **1-Click Auto-Fix Preview + Apply Patched Rust & Re-Scan**, patching all 8 vulnerable rules in `vault_vulnerable.rs` cleanly down to `0/8 PASS`.
  - Added 100% client-side **Download Security Audit Report** actions for both **SARIF 2.1.0 (`.sarif.json`)** and **Markdown (`.md`)** (plus Diff SARIF/Markdown downloads).
- **Visual Instruction Account-Matrix, 8-Byte Discriminator & Solana Rent-Exempt Lamports Inspector (`src/core/crypto-solana.ts`, `src/core/idl-parser.ts`, `web/`, `docs/`):**
  - Added exact Solana runtime rent-exempt estimator (`estimateRentExemptLamports(dataBytes) = (128 + dataBytes) * 3480 * 2`, e.g., `VaultState = 57 B` -> `1,287,600 lamports / 0.00128760 SOL`, `StakePool = 85 B` -> `1,482,480 lamports`).
  - Added per-instruction Account-Matrix table with color-coded `SIGNER`, `MUTABLE`, `PDA`, `INIT`, `FIXED`, and `NO SIGNER!` warning badges, `sha256("global:<snake_case>")[0..8]` hex discriminator strips, and exact Borsh byte-offset layout tables.
- **Interactive 3-Preset Solana Ecosystem Library & Token-2022 Staking Pool Fixtures (`fixtures/token2022-staking/`, `web/fixtures.js`):**
  - Added 1-click Ecosystem Preset bar: *(1) Vulnerable Vault (8/8 CWE)*, *(2) Hardened SPL Vault (0/8 PASS)*, *(3) Token-2022 Staking Pool v1 -> v2 Upgrade Diff* catching `CRITICAL` signer regression (`update_reward_rate.admin`) + PDA seed schema shift (`stake_pool -> stake_pool_v2`) + `StakePool` struct layout mutation (`85 B -> 93 B`) + arg widening (`u16 -> u64`).
- **Byte-Identical `web/` ↔ `docs/` Parity & Dual-Mode Playwright Audit (`tests/playwright_audit.py`):**
  - Synchronized all Web Explorer assets (`index.html`, `styles.css`, `app.js`, `engine.js`, `fixtures.js`, `favicon.svg`, `privacy.html`) byte-identically between `web/` and `docs/` with strict zero-CDN CSP and zero unsafe DOM sinks.
  - Expanded `tests/playwright_audit.py` with `--mode local` and `--mode docs` (`/anchorpulse/` subpath mount), download verification, and active XSS probe verification across Desktop `1440x900` and Mobile `390x844`.

## [1.0.0] - 2026-12-26

### Added
- **Dual-Spec Anchor IDL Parser & Normalizer (`src/core/idl-parser.ts`):**
  - Parses and normalizes both **Anchor v0.30+ (`spec: 0.1.0`)** and **Legacy (v0.28/v0.29)** IDL JSON schemas.
  - Verifies 8-byte SHA-256 Anchor discriminators (`global:<snake_case>`, `account:<Name>`, `event:<Name>`), estimates fixed Borsh struct byte sizes, and extracts complete `signer`/`writable`/`PDA`/fixed-address matrices.
- **Breaking-Change & Security-Regression IDL Diff Engine (`src/core/idl-diff.ts`, `src/core/sarif.ts`):**
  - Evaluates 11 semantic compatibility rules (`AP-DIFF-001`..`AP-DIFF-011`) across any pair of Anchor IDLs, including Legacy-to-v0.30+ migrations.
  - Escalates dropped `signer: true -> false` flags as `CRITICAL` security regressions and exports **JSON**, **Markdown**, and **OASIS SARIF 2.1.0** reports with deterministic CI fail gates (`--fail-on-breaking` exit code `2`).
- **8-Rule Anchor Rust + IDL Static Security Pre-Flight Scanner (`src/core/security-scanner.ts`):**
  - Detects classic Solana Anchor vulnerabilities (`AP-SEC-001` through `AP-SEC-008`): missing `Signer<'info>`, missing/empty `/// CHECK:`, mutable account missing `has_one`/owner check or raw `try_from_slice`, unguarded `init_if_needed`, arbitrary CPI `invoke`/`invoke_signed`, unchecked balance arithmetic, manual close Account Revival risk, and non-canonical PDA bump handling.
  - Performs Rust-to-IDL cross-checks (instruction parity, signer alignment, discriminator integrity) and outputs **JSON**, **Markdown**, and **OASIS SARIF 2.1.0** with `--fail-on-findings` exit code `2`.
- **Pure-BigInt Ed25519 Canonical PDA Blueprint Engine (`src/core/crypto-solana.ts`, `src/core/pda-blueprint.ts`):**
  - Implements zero-dependency Base58, SHA-256, and twisted-Edwards Ed25519 off-curve point checks (`-x^2 + y^2 = 1 + d*x^2*y^2 mod p`), verified bit-for-bit against Solana Mainnet Metaplex Metadata PDAs (Wrapped SOL and USDC).
  - Generates copy-paste Anchor Rust `#[account(seeds = [...], bump)]` constraints and `@solana/web3.js` `PublicKey.findProgramAddressSync(...)` snippets.
- **Native `stdio` JSON-RPC 2.0 MCP Server (`src/mcp-server.ts`):**
  - Exposes 4 local tools (`inspect_idl`, `diff_idl`, `scan_anchor_security`, `derive_pda_blueprint`) for Cursor, Claude Desktop, and Windsurf with zero network calls.
- **Client-Side Web Explorer (`web/` & GitHub Pages `docs/`):**
  - 100% browser-side interactive workbench (`https://ngrey9.github.io/anchorpulse/`) covering all 4 modules with zero external CDNs, strict CSP, zero `innerHTML`, zero inline handlers/styles, and a dedicated privacy policy page (`docs/privacy.html`).
- **Automated Verification & OpenSSF Governance:**
  - Zero-dependency `node --test` suite covering cryptographic vectors, adversarial true/false-positive security rules, real subprocess `stdio` MCP E2E, Node-vs-Browser engine parity, and repository hygiene, plus cross-platform Linux/Windows Node 24 GitHub Actions CI (`.github/workflows/ci.yml`), `LICENSE` (MIT), `SECURITY.md`, and `CONTRIBUTING.md`.
