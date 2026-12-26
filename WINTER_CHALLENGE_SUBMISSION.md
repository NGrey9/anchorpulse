# AnchorPulse — Superteam Vietnam `Build Station: Winter Challenge` Submission

- **Project Name:** AnchorPulse (`v1.1.0`)
- **Live Browser Demo (Zero Install):** `https://ngrey9.github.io/anchorpulse/`
- **Target Tracks:** Open Track (`$7,000` USDC pool) & Constructors' Award — Developer Tooling Track (`$1,000` USDC pool)
- **Builder / Maintainer:** Nguyen Thanh Nhan (`NGrey9`, VeriStack Studio — `nguyennhanqng123@gmail.com`)
- **License:** MIT Open-Source Public Good
- **Runtime Footprint:** Node.js >= 24 native TypeScript, **0 external runtime dependencies**, **0 mainnet RPC calls**, **0 private keys**
- **Program Verification Date:** December 26, 2026 (`https://vn.superteam.fun/winter-challenge/`, deadline January 16, 2027)

---

## 1. One-Line Pitch

**AnchorPulse** is a zero-dependency, local-first Solana Anchor IDL Inspector, Breaking-Change Diff Engine (with OASIS SARIF 2.1.0 CI output), 8-Rule Rust+IDL Static Security Pre-Flight Scanner, and Native `stdio` MCP Server that stops AI coding agents and Solana developers from shipping broken PDAs, silent IDL regressions, and classic Anchor vulnerabilities before deployment.

---

## 2. Problem & Solution (Judging Criterion #2)

### The Real Gap in Solana Development (2026–2027)
In 2026–2027, most Solana builders—especially transfer developers from Web2/EVM and university builders joining Superteam Vietnam cohorts—write Anchor programs and TypeScript clients using AI coding agents (Cursor, Claude Code, Windsurf). That workflow creates three high-frequency failure modes before code ever reaches mainnet:

1. **Silent Anchor IDL Breaking Changes:** Upgrading programs between Anchor Legacy (v0.28/v0.29) and v0.30+ (or iterating rapidly before a hackathon Demo Day) routinely alters account ordering, drops a `signer` flag, mutates Borsh argument widths (`u64 -> u128`), shifts error codes, or changes PDA seed schemas—breaking frontend clients and CPI integrators without warning.
2. **Recurring Anchor Security Footguns:** AI assistants still routinely emit `AccountInfo` without `Signer<'info>` or `/// CHECK:`, mutable `Account<'info, T>` without `has_one`, unchecked `init_if_needed`, raw `invoke()` CPIs against unvalidated `AccountInfo` program IDs, unchecked `+`/`-`/`*` balance arithmetic, incomplete manual account closure (Account Revival), and user-supplied non-canonical PDA bumps.
3. **Offline PDA & Discriminator Blindness:** Coding agents guess PDA seeds or instruction discriminators by pattern-matching instead of executing exact cryptographic SHA-256 + Ed25519 off-curve verification, causing opaque `ConstraintSeeds` and `InstructionFallbackNotFound` errors during localnet testing.

### How AnchorPulse Works Today (100% Working Local Implementation)
AnchorPulse ships four tightly integrated modules backed by a single zero-dependency TypeScript core (`src/core/`):

1. **Dual-Spec Anchor IDL Account-Matrix, Discriminator & Rent-Exempt Inspector (`src/core/idl-parser.ts`):**
   - Parses both **Anchor v0.30+ (`spec: 0.1.0`)** and **Legacy (v0.28/v0.29)** IDL JSONs.
   - Recomputes canonical 8-byte SHA-256 Anchor discriminators (`sha256("global:<snake_case>")[0..8]`, `account:<Name>`, `event:<Name>`) with hex readout and flags any mismatch.
   - Renders a visual **Instruction Account-Matrix** (`SIGNER`, `MUTABLE`, `PDA`, `INIT`, `FIXED`, plus red `NO SIGNER!` alerts on privileged names) and computes exact **Borsh byte-offset layouts + Solana runtime Rent-Exempt Lamports** (`(128 + dataBytes) × 6,960`, e.g., `VaultState = 57 B` → `1,287,600 lamports / 0.00128760 SOL`, `StakePool = 85 B` → `1,482,480 lamports`).
2. **Breaking-Change & Security-Regression IDL Diff Engine (`src/core/idl-diff.ts`, `src/core/sarif.ts`):**
   - Evaluates 11 structured rules (`AP-DIFF-001`..`AP-DIFF-011`) across any pair of Anchor IDLs (including Legacy-to-v0.30+ and **Token-2022 Staking Pool v1 -> v2** upgrades).
   - Escalates dropped `signer: true -> false` flags as **`CRITICAL` Security Regressions**, flags PDA seed shifts and Borsh struct mutations, and exports **JSON**, **Markdown**, and **OASIS SARIF 2.1.0** for GitHub Code Scanning / CI fail gates (`--fail-on-breaking`).
3. **8-Rule Anchor Rust + IDL Security Pre-Flight Scanner with Side-by-Side Patch Diff & 1-Click Auto-Fix (`src/core/security-scanner.ts`):**
   - Parses `#[derive(Accounts)]` structs (including multi-line `#[account(...)]`, `#[instruction(...)]`, and `/// CHECK:` comments) and `#[program]` handlers while stripping comments/strings to keep false positives near zero.
   - Checks all 8 high-impact Anchor vulnerabilities (`AP-SEC-001` through `AP-SEC-008`, 100% CWE parity across Node, Browser, SARIF, and Markdown) with **Side-by-Side Vulnerable vs Patched Rust Diffs**, 1-click **Copy Fixed Rust Patch**, **1-Click Auto-Fix Preview** (deterministically patching all 8 rules so re-scan flips `GATE FAIL` → `GATE PASS`), **Download SARIF 2.1.0 / Markdown**, and **Rust <-> IDL Cross-Checks**.
4. **Pure-BigInt Ed25519 Canonical PDA Blueprint Engine + Native `stdio` MCP Server (`src/mcp-server.ts`) + Interactive 3-Preset Web Explorer (`web/` & `docs/`):**
   - Implements full Base58, SHA-256, and twisted-Edwards Ed25519 on-curve decompression check (`-x^2 + y^2 = 1 + d*x^2*y^2 mod p`) with zero external packages—verified bit-for-bit against Solana Mainnet Metaplex Metadata PDAs (Wrapped SOL `6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X` bump `255`, USDC `5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq` bump `255`).
   - Exposes 4 live MCP tools (`inspect_idl`, `diff_idl`, `scan_anchor_security`, `derive_pda_blueprint`) over native JSON-RPC 2.0 `stdio` for Cursor, Claude Desktop, and Windsurf.
   - Ships a zero-CDN, strict-CSP **100% Client-Side Web Explorer** (`https://ngrey9.github.io/anchorpulse/`, zero `innerHTML`, zero inline `on*`/`style=`) featuring a **3-Preset Solana Ecosystem Library**: *(1) Vulnerable Vault (8/8 CWE)*, *(2) Hardened SPL Vault (0/8 PASS)*, and *(3) Token-2022 Staking Pool v1 -> v2 Upgrade Diff*.

### Honest Comparison Against Existing Tools

| Capability | AnchorPulse | `anchor idl` CLI | Sec3 X-Ray / Audit SaaS | Trident / Fuzzers |
| --- | --- | --- | --- | --- |
| Zero-dep local install (`node` only, <1s run) | Yes | Requires full Rust/Anchor toolchain | Cloud/SaaS or proprietary binary | Requires Rust compile + fuzz loop |
| Dual v0.30+ & Legacy IDL breaking-change diff | Yes (`AP-DIFF-001..011`) | No native semantic diff | No | No |
| OASIS SARIF 2.1.0 CI/CD output (Diff + Security) | Yes | No | Paid/Enterprise | No |
| Rust `.rs` + IDL cross-check (8 classic Anchor rules) | Yes (lightweight static pre-flight) | No | Deep proprietary MIR/LLVM analysis | Dynamic runtime fuzzing |
| Native `stdio` MCP server for Cursor / Claude / Windsurf | Yes (4 live tools) | No | No | No |
| Offline canonical PDA derivation + Rust/TS codegen | Yes (pure BigInt Ed25519) | No | No | No |

*Positioning note:* AnchorPulse does **not** claim to replace a full formal security audit or runtime fuzzer like Trident. It acts as the **instant, sub-second pre-flight seatbelt** that catches the top 8 Anchor bugs and IDL breaking changes right inside the developer's IDE, AI agent loop, and GitHub Pull Request CI before expensive audits or testnet deploys.

---

## 3. Founder Fit (Judging Criterion #1)

- **Maintainer:** Nguyen Thanh Nhan (`NGrey9`, VeriStack Studio — Vietnam-based independent software engineer).
- **Relevant Engineering Track Record:** Built open-source developer tooling, local-first MCP servers, static security/compliance scanners, and CI/CD developer utilities with strict zero-dependency architectures and adversarial automated test suites.
- **Engineering Discipline & AI-Assisted Transparency:** AnchorPulse was architected, implemented, and verified using modern AI-assisted software engineering practices with deterministic human-reviewed specifications, cryptographic mainnet vector verification, adversarial false-positive/true-positive security test suites, real child-process `stdio` MCP E2E tests, and Playwright Chromium UI audits. Every claim in this submission is backed by a runnable command inside the repository.

---

## 4. Market Size & Go-to-Market Plan (Judging Criterion #3)

- **Target Users:**
  1. **Active Solana / Anchor Developers & Hackathon Builders** (Superteam Vietnam Winter Challenge cohorts, Colosseum 2027 global hackathon teams, Vietnam university blockchain clubs).
  2. **AI-Native Solana Engineering Teams** adopting Cursor, Claude Code, and Windsurf who need deterministic MCP guardrails so agents stop hallucinating PDA seeds and unsafe `AccountInfo` structs.
  3. **Solana Protocol Maintainers & DevSecOps Teams** seeking a free MIT GitHub Code Scanning (SARIF 2.1.0) pre-flight check for Anchor IDL compatibility and security regressions on every PR.
- **Distribution Strategy (Zero-Spam, Developer-Led):**
  1. **Instant Open-Source Utility:** Publish as MIT on GitHub and npm (`npx anchorpulse`) + register `anchorpulse-mcp` in the Official MCP Registry for one-click IDE discovery.
  2. **Vietnam Ecosystem Anchoring:** Contribute a bilingual English/Vietnamese *Anchor Pre-Flight Security & AI-Agent Playbook* to the Superteam Vietnam Education Hub and run hands-on workshops for transfer developers and university teams preparing for Colosseum 2027.
  3. **Composable CI Ecosystem:** Package as a drop-in GitHub Action producing SARIF 2.1.0 annotations directly on Pull Requests modifying `programs/**/*.rs` or `target/idl/*.json`.

---

## 5. Verification Evidence (Reproducible Locally in Seconds)

Every artifact in this repository runs offline with Node.js >= 24 (`npm test`):
- **Reference Fixtures:**
  - `fixtures/vault-secure/vault_secure.rs` + `vault_secure.idl.json` + `vault_secure_legacy.idl.json` -> **PASS (`0/100` risk, 0 false positives, 4/4 Rust-IDL parity, 100% SHA-256 discriminator match, `VaultState = 57 B` / `1,287,600 lamports`)**.
  - `fixtures/vault-vulnerable/vault_vulnerable.rs` + `vault_vulnerable.idl.json` -> **FAIL (`100/100` risk, catches all 8 rules `AP-SEC-001`..`AP-SEC-008` with 8/8 CWE parity, side-by-side Rust patch diffs, and 1-Click Auto-Fix turning re-scan into `0/8 PASS`)**.
  - `fixtures/token2022-staking/staking_pool_v1.idl.json` -> `staking_pool_v2_upgrade.idl.json` -> catches **1 CRITICAL security regression** (`update_reward_rate.admin` dropped `signer: true -> false`), **PDA seed schema shift** (`stake_pool -> stake_pool_v2`), **StakePool layout change** (`85 B -> 93 B`), and **arg width change** (`u16 -> u64`).
  - `diff vault_secure -> vault_vulnerable` -> catches **1 CRITICAL security regression** (`withdraw.authority` dropped `signer: true -> false`), breaking account reorder, argument width change (`u64 -> u128`), PDA seed drift, and error code shifts.
- **Automated Test Suites (`npm test` — 33+ PASS, 0 fail):**
  - Core unit & integration tests (Solana Mainnet PDA derivation vectors & Ed25519 off-curve checks, Rent-Exempt Lamports math, v0.30+/Legacy IDL Account-Matrix parsing, Token-2022 upgrade diff, SARIF 2.1.0 schema checks).
  - Adversarial security rule suite (true positives, false-positive immunity, 8/8 CWE parity across Node/SARIF/Markdown/Browser, and 1-Click Auto-Fix 0/8 re-scan proof).
  - Real child-process `stdio` JSON-RPC 2.0 MCP E2E tests covering `initialize`, `tools/list`, all 4 `tools/call` handlers, and protocol error handling.
  - Node-core vs Browser-engine 100% parity verification + Playwright Chromium UI audits (`--mode local` & `--mode docs` under `/anchorpulse/`, `1440x900` desktop & `390x844` mobile, 0 console/page/network/overflow errors, downloads verified, active XSS probe blocked).
