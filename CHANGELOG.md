# Changelog

All notable changes to **AnchorPulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
