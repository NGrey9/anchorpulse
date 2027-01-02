# AnchorPulse `v1.1.0`

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ngrey9-anchorpulse-9a61d76e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ngrey9-anchorpulse-9a61d76e)

**Zero-dependency, local-first Solana Anchor IDL Account-Matrix & Rent-Exempt Inspector, Breaking-Change Diff Engine (SARIF 2.1.0), 8-Rule Static Security Pre-Flight Scanner with Before/After Rust Patch Diffs & 1-Click Auto-Fix, Ed25519 PDA Blueprint Studio, and Native `stdio` MCP Server.**

- **Live 1-Click Web Explorer (GitHub Pages):** [https://ngrey9.github.io/anchorpulse/](https://ngrey9.github.io/anchorpulse/) *(100% client-side in your browser — zero install, zero backend, zero RPC, zero private keys)*
- **Source Repository:** [https://github.com/NGrey9/anchorpulse](https://github.com/NGrey9/anchorpulse)
- **License:** [MIT License](./LICENSE) (Open-Source Public Good)
- **Runtime:** Node.js `>= 24.0.0` native TypeScript · **`0` external runtime dependencies** · **`0` mainnet RPC calls** · **`0` private keys**

---

## Why AnchorPulse?

Solana teams and AI coding agents (Cursor, Claude Desktop, Windsurf) routinely hit three avoidable pre-deployment failures when iterating on Anchor programs:

1. **Silent Anchor IDL Breaking Changes:** Upgrading between Anchor Legacy (`v0.28`/`v0.29`) and `v0.30+`—or refactoring instructions before a release—can reorder accounts, drop a `signer` flag, change Borsh argument widths (`u64 -> u128`), shift PDA seeds, or alter 8-byte discriminators without warning.
2. **Recurring Anchor Security Footguns:** Missing `Signer<'info>` on privileged authorities, missing `/// CHECK:` safety comments on `AccountInfo`/`UncheckedAccount`, mutable `Account<'info, T>` without `has_one`, unguarded `init_if_needed`, arbitrary CPI `invoke()`, unchecked arithmetic, manual close Account Revival, and user-supplied non-canonical PDA bumps.
3. **PDA & Discriminator Guesswork in AI Loops:** Coding agents guess instruction discriminators or PDA bumps instead of running exact SHA-256 + Ed25519 off-curve math.

**AnchorPulse** provides a single sub-second, zero-dependency pre-flight toolset for **humans (CLI + GitHub Pages Web Explorer + SARIF CI)** and **AI coding agents (native `stdio` MCP server)**.

---

## Live Browser Explorer (Zero Setup — 3-Preset Solana Ecosystem Library)

Open **[https://ngrey9.github.io/anchorpulse/](https://ngrey9.github.io/anchorpulse/)** to launch all four interactive workbenches directly in your browser using the **1-Click Solana Ecosystem Preset Library** *(1. Vulnerable Vault 8/8 CWE · 2. Hardened SPL Vault 0/8 PASS · 3. Token-2022 Staking Pool Upgrade Diff)*:

1. **IDL Account-Matrix, Discriminators & Rent-Exempt Inspector:** Parse Anchor `v0.30+` and Legacy `v0.28`/`v0.29` IDLs, inspect every instruction's visual **Account-Matrix** (`SIGNER`, `MUTABLE`, `PDA`, `INIT`, `FIXED`, plus red `NO SIGNER!` alerts), verify 8-byte `sha256("global:<snake_case>")[0..8]` discriminators, and inspect **Borsh byte-offset layouts + Solana runtime Rent-Exempt Lamports** (`(128 + dataBytes) × 6,960` — e.g., `VaultState = 57 B` → `1,287,600 lamports / 0.00128760 SOL`).
2. **Breaking-Change Diff + SARIF 2.1.0 / Markdown Export:** Diff any two IDLs (including Legacy → `v0.30+` and **Token-2022 Staking Pool v1 → v2** upgrades), flag `CRITICAL` signer regressions + PDA seed shifts + Borsh layout mutations, preview SARIF 2.1.0, and download `.sarif.json` or `.md` reports.
3. **Security Pre-Flight & Before/After Rust Patch Studio (8 Rules · 8/8 CWE Parity):** Scan `vault_vulnerable.rs` or any Anchor Rust code pasted directly into the browser; every finding (`AP-SEC-001..008`) renders a **Side-by-Side Vulnerable vs Patched Rust Diff**, **Copy Fixed Rust Patch** button, **1-Click Auto-Fix Preview** (apply patched Rust & re-scan straight to `GATE PASS`), and client-side **Download SARIF 2.1.0 / Markdown Audit Report**.
4. **PDA Blueprint Studio:** Derive canonical Solana PDAs offline using pure-`BigInt` Ed25519 off-curve math (preloaded with the verified Solana Mainnet Wrapped SOL Metaplex Metadata PDA `6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X`, bump `255`) and copy ready-to-use Anchor Rust & `@solana/web3.js` TypeScript snippets.

---

## Core Capabilities

### 1. Dual-Spec Anchor IDL Parser (`src/core/idl-parser.ts`)
- Normalizes both **Anchor `v0.30+` (`spec: 0.1.0`)** and **Legacy (`v0.28`/`v0.29`)** IDL JSON files.
- Recomputes canonical 8-byte SHA-256 discriminators (`global:<snake_case>`, `account:<Name>`, `event:<Name>`) and reports mismatches.
- Estimates fixed Borsh struct layouts (`8-byte discriminator + field widths`) and validates program pubkeys.

### 2. Breaking-Change & Security-Regression Diff (`src/core/idl-diff.ts`, `src/core/sarif.ts`)
Evaluates 11 structured rules (`AP-DIFF-001`..`AP-DIFF-011`) covering program address changes, removed instructions, discriminator drift, reordered accounts, dropped `signer` flags (`CRITICAL` security regression), writable/arg/PDA/struct-layout mutations, and error-code shifts. Exports **JSON**, **Markdown**, and **OASIS SARIF 2.1.0** with CI exit code `2` via `--fail-on-breaking`.

### 3. 8-Rule Static Security Pre-Flight Scanner (`src/core/security-scanner.ts`)

| Rule ID | Severity | CWE | Check Summary |
| :--- | :---: | :---: | :--- |
| `AP-SEC-001` | `CRITICAL` | `CWE-862` | Missing `Signer<'info>` or `#[account(signer)]` on privileged account (`authority`, `admin`, `owner`, `payer`, etc.) |
| `AP-SEC-002` | `HIGH` | `CWE-20` | `AccountInfo` / `UncheckedAccount` missing a non-empty `/// CHECK:` safety rationale |
| `AP-SEC-003` | `HIGH` | `CWE-285` | Mutable `Account<'info, T>` missing `has_one` / owner constraint or raw `try_from_slice` without owner verification |
| `AP-SEC-004` | `HIGH` | `CWE-665` | `init_if_needed` re-initialization risk without explicit `is_initialized` guard |
| `AP-SEC-005` | `CRITICAL` | `CWE-94` | Arbitrary CPI via `invoke` / `invoke_signed` without verified `Program<'info, ...>` or explicit program ID check |
| `AP-SEC-006` | `HIGH` | `CWE-190` | Unchecked arithmetic (`+`, `-`, `*`, `+=`, `-=`, `*=`) on balances, lamports, or amounts instead of `checked_*` |
| `AP-SEC-007` | `HIGH` | `CWE-672` | Manual account closure draining lamports to `0` without writing `CLOSED_ACCOUNT_DISCRIMINATOR` (Account Revival) |
| `AP-SEC-008` | `HIGH` | `CWE-345` | Non-canonical PDA bump (`Pubkey::create_program_address` or user-supplied bump argument without canonical derivation) |

Includes **Rust ↔ IDL cross-checks** for instruction surface parity, signer alignment, and discriminator integrity.

### 4. Pure-BigInt Ed25519 Canonical PDA Engine (`src/core/crypto-solana.ts`, `src/core/pda-blueprint.ts`)
Implements Base58, SHA-256, and twisted-Edwards Ed25519 on-curve decompression (`-x^2 + y^2 = 1 + d*x^2*y^2 mod p`) with zero external packages—verified bit-for-bit against Solana Mainnet Metaplex Metadata PDAs:
- **Wrapped SOL Metadata PDA:** `6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X` (canonical bump `255`)
- **USDC Metadata PDA:** `5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq` (canonical bump `255`)

---

## Quickstart (Node.js >= 24, Zero `npm install`)

```bash
git clone https://github.com/NGrey9/anchorpulse.git
cd anchorpulse

# 1. Inspect an Anchor IDL and verify SHA-256 discriminators
node src/cli.ts inspect fixtures/vault-secure/vault_secure.idl.json --format markdown

# 2. Diff two IDLs for breaking changes & security regressions (Vault or Token-2022 Staking Pool v1 -> v2)
node src/cli.ts diff fixtures/vault-secure/vault_secure.idl.json fixtures/vault-vulnerable/vault_vulnerable.idl.json --format sarif
node src/cli.ts diff fixtures/token2022-staking/staking_pool_v1.idl.json fixtures/token2022-staking/staking_pool_v2_upgrade.idl.json --format markdown

# 3. Run CI breaking-change gate (exits 2 on breaking changes, 0 when compatible)
node src/cli.ts diff fixtures/vault-secure/vault_secure.idl.json fixtures/vault-vulnerable/vault_vulnerable.idl.json --fail-on-breaking

# 4. Run 8-rule static security pre-flight on Rust + IDL (exits 2 on findings, 0 when clean)
node src/cli.ts scan fixtures/vault-vulnerable/vault_vulnerable.rs --idl fixtures/vault-vulnerable/vault_vulnerable.idl.json --format markdown
node src/cli.ts scan fixtures/vault-secure/vault_secure.rs --idl fixtures/vault-secure/vault_secure.idl.json --fail-on-findings

# 5. Derive a canonical Mainnet Solana PDA offline + emit Rust & TypeScript snippets
node src/cli.ts pda \
  --program metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s \
  --seed utf8:metadata \
  --seed pubkey:metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s \
  --seed pubkey:So11111111111111111111111111111111111111112 \
  --format text

# 6. Launch the local Web Explorer server on http://127.0.0.1:4789
npm run web

# 7. Run the complete automated test suite (unit, adversarial security, real stdio MCP E2E, parity)
npm test
```

---

## Native `stdio` MCP Server (`anchorpulse-mcp`)

AnchorPulse ships a zero-dependency JSON-RPC 2.0 `stdio` Model Context Protocol server (`src/mcp-server.ts`, protocol `2024-11-05`) exposing four deterministic local tools:

| MCP Tool | Purpose | Key Inputs |
| :--- | :--- | :--- |
| `inspect_idl` | Parse v0.30+/Legacy IDL & verify discriminators | `idlPath` or `idlJson` |
| `diff_idl` | Semantic breaking-change & signer regression diff | `basePath`/`baseJson`, `targetPath`/`targetJson`, `format` (`json`\|`markdown`\|`sarif`) |
| `scan_anchor_security` | 8-rule Rust + IDL static pre-flight scanner | `rustPath`/`rustSource`, optional `idlPath`/`idlJson`, `format` |
| `derive_pda_blueprint` | Offline canonical Ed25519 PDA + Rust/TS codegen | `programId`, `seeds[]` (`utf8`, `pubkey`, `u8`, `u16le`, `u32le`, `u64le`, `hex`, `bytes`) |

### Configure Cursor, Claude Desktop, or Windsurf

Add the server block below to:
- **Cursor:** `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global)
- **Claude Desktop:** `claude_desktop_config.json`
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`

Replace `/absolute/path/to/anchorpulse` with the absolute path where you cloned this repository (requires Node.js >= 24 on `PATH`):

```json
{
  "mcpServers": {
    "anchorpulse": {
      "command": "node",
      "args": ["/absolute/path/to/anchorpulse/src/mcp-server.ts"]
    }
  }
}
```

---

## GitHub Code Scanning (SARIF 2.1.0) Example

```yaml
- name: Run AnchorPulse Security Pre-Flight (SARIF)
  run: |
    node src/cli.ts scan programs/vault/src/lib.rs \
      --idl target/idl/vault.json \
      --format sarif > anchorpulse-security.sarif
```

Upload `anchorpulse-security.sarif` using `github/codeql-action/upload-sarif@v3` to surface findings inline on Pull Requests.

---

## Repository Structure

```text
anchorpulse/
├── src/
│   ├── cli.ts                    # Zero-dep CLI (inspect, diff, scan, pda, serve, mcp)
│   ├── mcp-server.ts             # Native JSON-RPC 2.0 stdio MCP server (4 tools)
│   ├── web-server.ts             # Localhost-only HTTP server with strict CSP & path containment
│   └── core/
│       ├── crypto-solana.ts      # Pure-BigInt Ed25519 off-curve check, Base58 & SHA-256
│       ├── idl-parser.ts         # Anchor v0.30+ & Legacy v0.28/v0.29 normalizer
│       ├── idl-diff.ts           # 11-rule breaking-change & security-regression diff engine
│       ├── security-scanner.ts   # 8-rule Rust + IDL static pre-flight analyzer
│       ├── pda-blueprint.ts      # Canonical PDA solver & Rust/TypeScript code generator
│       ├── sarif.ts              # OASIS SARIF 2.1.0 exporter
│       └── types.ts              # Shared TypeScript interfaces
├── web/                          # Local Web Explorer UI (zero CDN, zero innerHTML, byte-identical to docs/)
├── docs/                         # GitHub Pages 100% client-side Web Explorer (byte-identical to web/ + .nojekyll)
├── fixtures/                     # Vault Secure (v0.30+/v0.29), Vault Vulnerable & Token-2022 Staking Pool v1/v2
├── tests/                        # Node 24 unit, adversarial security, MCP E2E, parity & Playwright audits
├── .github/workflows/ci.yml      # Cross-platform Linux + Windows Node 24 CI
├── WINTER_CHALLENGE_SUBMISSION.md
├── INSTAGRANT_APPLICATION.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── LICENSE
```

---

## Scope, Limitations & AI-Assisted Transparency

- **Honest Technical Scope:** AnchorPulse is a fast static pre-flight seatbelt designed to catch the top 8 Anchor security bugs and IDL breaking changes inside your IDE, AI agent loop, and CI pipeline. Because it operates without compiling Rust through `rustc`/MIR, it cannot evaluate arbitrary cross-crate procedural macros or dynamic runtime CPI call graphs—it complements, rather than replaces, `anchor test`, runtime fuzzing (e.g., Trident), and professional human security audits.
- **AI-Assisted Engineering Disclosure:** Core specifications, static rule patterns, cryptographic verification harnesses, documentation, and adversarial test suites were built using modern AI-assisted software engineering workflows under human architectural direction and verified end-to-end with deterministic unit tests, Solana Mainnet PDA vectors, real subprocess `stdio` MCP E2E tests, and Playwright Chromium audits.

---

## Accompanying Public-Good Documents & Governance

- [WINTER_CHALLENGE_SUBMISSION.md](./WINTER_CHALLENGE_SUBMISSION.md) — Superteam Vietnam Build Station: Winter Challenge technical submission
- [INSTAGRANT_APPLICATION.md](./INSTAGRANT_APPLICATION.md) — Open-source public-goods milestone grant proposal
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and security design invariants
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Contribution workflow and parity verification standards
- [CHANGELOG.md](./CHANGELOG.md) — Release history
- [LICENSE](./LICENSE) — MIT License (`Nguyen Thanh Nhan / VeriStack Studio`)

---

## VeriStack Studio — 8 Active Official MCP Registry Servers

**AnchorPulse** (`io.github.NGrey9/anchorpulse` · `ghcr.io/ngrey9/anchorpulse:v1.1.0`) is part of the **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** zero-dependency, Strict-CSP offline ecosystem (`8` active Official MCP Registry servers, `0` telemetry):

| Server | Focus | Live Workbench | Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp (`$9–$39`)** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | `io.github.NGrey9/burnclamp` |
| **PinFence (`$9–$39`)** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | `io.github.NGrey9/pinfence` |
| **HookGuard (`$9–$39`)** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | `io.github.NGrey9/hookguard` |
| **RowFence (`$9–$39`)** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | `io.github.NGrey9/rowfence` |

Save `$48` (`$97` value -> `$49 USD` one-time) with the **[VeriStack MCP Security + FinOps All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)** (BurnClamp Team `$39` + PinFence SecOps `$39` + DataExit Starter `$19`) or browse all 8 servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**.

## Maintainer

**Nguyen Thanh Nhan** (`NGrey9` · VeriStack Studio)  
Email: `nguyennhanqng123@gmail.com` · Portfolio: [https://ngrey9.github.io/veristack-studio/](https://ngrey9.github.io/veristack-studio/)
