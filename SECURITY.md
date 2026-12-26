# Security Policy

## Supported Versions

Security fixes are actively maintained for the `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests prior to coordinated triage.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/anchorpulse/security/advisories/new](https://github.com/NGrey9/anchorpulse/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[AnchorPulse Security]`)

Please include:
- Affected component (`src/core/`, `src/cli.ts`, `src/mcp-server.ts`, `src/web-server.ts`, `web/`, or `docs/`) and version/commit SHA.
- Concrete reproduction steps, minimal Anchor `.rs` or IDL `.json` fixture, and observed vs. expected behavior.
- Potential security impact (for example: scanner false-negative bypass, path traversal in `web-server.ts`, XSS/CSP bypass in `web/` or `docs/`, cryptographic PDA derivation mismatch, or parser denial-of-service).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Severity Classification:** Within **5 business days**, with confirmation of reproducibility and remediation target.
- **Critical / High Vulnerabilities:** Prioritized for emergency patch and advisory release within **7 calendar days**.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch and regression test are published.
- **Credit:** Reporters are credited in release notes and GitHub Security Advisories unless anonymity is requested.

## Security Design & Operational Boundaries

AnchorPulse enforces the following tested invariants:

- **Zero External Runtime Dependencies:** Runs natively on Node.js >= 24 built-ins with no third-party npm supply chain (`0` runtime packages).
- **Zero Private Keys & Zero Mainnet RPC Calls:** All IDL inspection, breaking-change diffing, static Rust analysis, and Ed25519 PDA derivation run locally without touching wallets, seed phrases, or external RPC endpoints.
- **Local Web Explorer & GitHub Pages Hardening (`web/` & `docs/`):** Strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'`), zero external CDN assets, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`, zero inline `on*` event handlers, and zero inline `style=` attributes.
- **Local HTTP Server Containment (`src/web-server.ts`):** Binds to `127.0.0.1` by default, enforces a `2 MiB` JSON payload cap, resolves static paths strictly within `web/` (returning `403` on traversal attempts), and emits `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- **Static Pre-Flight Scope:** AnchorPulse is a sub-second static pre-flight analyzer. It does not compile Rust via `rustc`/MIR, cannot trace cross-crate procedural macros or dynamic runtime CPI graphs, and complements—rather than replaces—`anchor test`, fuzzing (such as Trident), and formal human security audits.
