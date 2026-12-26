# AnchorPulse — Public-Goods Grant Application (Superteam Vietnam Instagrants & Solana Foundation Rolling Grants)

> **Live Portal Status Note (Verified December 26, 2026):**
> - **`Solana Foundation Vietnam Grants` (`https://superteam.fun/earn/grants/solana-foundation-vietnam-grants`):** API metadata shows `maxReward: $10,000 USDG`, `avgResponseTime: 30 Days`, `status: OPEN`, `isActive: true`, and `isPublished: false` (currently displayed as `Closed` on the Earn UI during the Winter Challenge window). This proposal is ready to submit immediately when the regional listing re-publishes OR via direct introduction to Superteam Vietnam leads at Build Station Demo Day (`Jan 16, 2027`).
> - **Parallel Rolling Submission (`https://solana.org/grants-funding`):** Formatted to also satisfy Solana Foundation's open-source Public Goods milestone-based grant requirements on a rolling basis.

---

## 1. Application Snapshot

- **Project Title:** AnchorPulse — Open-Source Anchor IDL Diff, 8-Rule Pre-Flight Security Scanner & Native MCP Server for Solana Developers
- **Applicant:** Nguyen Thanh Nhan (`NGrey9`, VeriStack Studio — Vietnam-based builder)
- **Contact:** `nguyennhanqng123@gmail.com` · GitHub: `https://github.com/NGrey9`
- **Grant Category:** Developer Tooling / Security Public Goods (100% Equity-Free, MIT License)
- **Requested Amount:** **`$7,500` USDG/USDC** (milestone-based across 30 calendar days: `$2,500` x 3 verifiable milestones)
- **Current Stage:** Working `v1.1.0` product live and verified locally & on GitHub Pages (`https://ngrey9.github.io/anchorpulse/`) — CLI + 8-rule Rust/IDL scanner with Side-by-Side Patch Diffs & 1-Click Auto-Fix + v0.30+/Legacy IDL Account-Matrix & Rent-Exempt Estimator + Token-2022 Staking Upgrade Diff + SARIF 2.1.0 / Markdown export + pure-BigInt Ed25519 PDA engine + 4-tool native `stdio` MCP server + 3-Preset Web Explorer + full automated test & dual-mode Playwright suites.

---

## 2. Why This Matters as a Solana Public Good

Solana's developer growth in Vietnam and globally is increasingly driven by AI-assisted engineering (Cursor, Claude Code, Windsurf) and rapid cross-ecosystem onboarding. Yet two critical gaps persist in everyday Anchor workflows:

1. **No lightweight, zero-dependency, CI-ready Anchor IDL compatibility & security pre-flight gate:** Teams discover breaking IDL changes (dropped `signer` flags, reordered `AccountMeta` slots, mutated Borsh args, shifted PDA seeds) only when frontend integrations break or external audits flag them weeks later.
2. **AI coding agents lack local cryptographic & static verification tools for Anchor:** Without a native Model Context Protocol (`stdio` MCP) toolset, coding assistants guess PDA seeds/bumps and generate unsafe `AccountInfo` / unchecked math / arbitrary CPI patterns.

**AnchorPulse** directly fills both gaps as an MIT-licensed public good:
- Runs locally in under 1 second with **zero external runtime dependencies**, **zero private keys**, and **zero mainnet RPC dependency**.
- Gives human developers a clean CLI, SARIF 2.1.0 CI integration, and offline Local Web Explorer UI.
- Gives AI coding agents 4 deterministic local MCP tools (`inspect_idl`, `diff_idl`, `scan_anchor_security`, `derive_pda_blueprint`) backed by exact SHA-256 + Ed25519 off-curve math.

---

## 3. Scope of Work & 30-Day Verifiable Milestones (`$7,500` Total)

No funds are requested for marketing fluff or closed-source infrastructure. Every dollar maps to open-source engineering deliverables verified by public CI tests and community workshops:

### Milestone 1 — Days 1–10 (`$2,500`): Expanded Anchor v0.30+/v0.31+ & Token-2022 Rule Pack + GitHub Action SARIF Gate
- **Deliverables:**
  1. Expand static security analyzer from 8 core Anchor rules (`AP-SEC-001`..`AP-SEC-008`) to **14 rules**, adding:
     - `AP-SEC-009`: SPL Token / Token-2022 mint & authority mismatch validation (`InterfaceAccount<'info, TokenAccount>` / `token::authority` checks).
     - `AP-SEC-010`: Duplicate mutable account aliasing (`vault_a.key() == vault_b.key()` self-transfer exploit).
     - `AP-SEC-011`: Unchecked `remaining_accounts` iteration without owner/discriminator verification.
     - `AP-SEC-012`: Missing `overflow-checks = true` in workspace `Cargo.toml` `[profile.release]`.
     - `AP-SEC-013`: Unvalidated Sysvar `AccountInfo` instead of `Sysvar<'info, ...>`.
     - `AP-SEC-014`: Unsafe `zero_copy` / `AccountLoader` alignment & `load_init()` misuse checks.
  2. Ship an official zero-secret **GitHub Action (`anchorpulse-action`)** that scans changed `programs/**/*.rs` and diffs `target/idl/*.json` against the base git branch, uploading native **SARIF 2.1.0** annotations to GitHub Security tab.
- **Verification Criteria:** Public MIT repository release `v1.1.0`, >= 100% passing unit + adversarial false-positive/true-positive tests on GitHub Actions CI, live SARIF upload verification on a public test PR.

### Milestone 2 — Days 11–20 (`$2,500`): Ecosystem Distribution, Official MCP Registry & Real Open-Source Protocol Benchmark Suite
- **Deliverables:**
  1. Publish `anchorpulse` (CLI + `anchorpulse-mcp` binary) to npm (`npx anchorpulse`) and publish the validated `server.json` manifest to the **Official MCP Registry** for discoverability in Cursor, Claude Desktop, and Windsurf.
  2. Run and publish an open **15-Protocol Anchor IDL & Security Regression Benchmark** against real public MIT/Apache Solana Anchor repositories (measuring parse compatibility across v0.28–v0.31, execution speed, and false-positive rate transparently—zero cherry-picking).
  3. Add IDL-to-PDA auto-extraction in `derive_pda_blueprint` so developers can pass `--idl target/idl/program.json --ix initialize_vault --account vault` directly to resolve PDAs from IDL metadata.
- **Verification Criteria:** Live npm package installable via `npx`, Official MCP Registry listing verified, benchmark reproduction script + markdown report committed to repo.

### Milestone 3 — Days 21–30 (`$2,500`): Bilingual Vietnam Builder Playbook & Live Pre-Colosseum Workshop
- **Deliverables:**
  1. Author and release a practical, bilingual **English + Vietnamese Anchor Pre-Flight Security & AI-Agent Playbook** covering all 14 Anchor security checks, IDL migration safety (v0.29 -> v0.30+), and configuring Cursor/Claude/Windsurf with `anchorpulse-mcp`—contributed directly to the **Superteam Vietnam Education Hub** (under CC-BY / MIT).
  2. Host one live hands-on online/hybrid workshop for Vietnam builders and university teams preparing for **Colosseum 2027**, walking through live vulnerability patching and CI SARIF setup, with open recording and workshop starter repo.
- **Verification Criteria:** Public bilingual docs live in repository and submitted to Superteam Vietnam Education Hub; workshop announcement, starter repo, and recorded walkthrough link delivered.

---

## 4. Transparent Budget Breakdown (`$7,500`)

| Cost Category | Allocation | Rationale |
| --- | --- | --- |
| Core Engineering & Rule Pack (M1: 14 rules + GitHub Action SARIF) | `$2,500` | ~10 full engineering days (parser/scanner hardening, adversarial fixtures, CI action) |
| Packaging, MCP Registry & 15-Protocol Benchmark (M2) | `$2,500` | ~10 full engineering days (npm CLI/MCP distribution, IDL-driven PDA extraction, real-world false-positive tuning) |
| Bilingual VN/EN Education Playbook & Live Builder Workshop (M3) | `$2,500` | ~10 days (bilingual technical documentation, worked exploit-to-fix examples, live session & maintainer triage) |
| **Total Requested** | **`$7,500`** | **100% open-source MIT public good · 0 equity · 0 commercial lock-in** |

---

## 5. Proof of Execution & Honest Risk Disclosure

- **Already Built Before Asking for Funding:** The complete AnchorPulse `v1.1.0` codebase (Account-Matrix & Rent-Exempt IDL inspector, breaking-change diff engine with Token-2022 staking upgrade preset, 8-rule Rust+IDL scanner with side-by-side patch diffs & 1-click Auto-Fix preview, SARIF 2.1.0 / Markdown exporters, pure-BigInt Ed25519 PDA verifier, 4-tool native `stdio` MCP server, 100% client-side GitHub Pages Web Explorer, and full automated test + Playwright Chromium suites) is already implemented and verifiable locally today.
- **Honest Technical Limitations:** Static analysis on Rust source without full `rustc`/MIR compilation cannot trace complex cross-crate macro expansions or runtime CPI call graphs. AnchorPulse explicitly documents its scope as a sub-second pre-flight static guardrail—complementing, not replacing, `anchor test`, Trident fuzzing, and human security audits.
- **AI-Assisted Development Disclosure:** Core specifications, security rules, cryptographic test vectors, and test harnesses were authored with AI-assisted coding workflows and verified end-to-end through deterministic tests, mainnet PDA cross-checks, and adversarial negative/positive fixtures.
- **Vietnam Compliance Note:** As a Vietnam-based builder operating under Vietnam's Law on Digital Technology Industry (effective Jan 1, 2026), Resolution `05/2025/NQ-CP`, and Decree `284/2026/NĐ-CP`, the applicant will coordinate disbursement format and tax documentation responsibly with Superteam Vietnam / Solana Foundation upon grant approval.
