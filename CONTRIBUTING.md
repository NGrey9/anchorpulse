# Contributing to AnchorPulse

Thank you for helping improve open-source Solana / Anchor developer tooling and static pre-flight security.

## Prerequisites

- **Node.js `>= 24.0.0`** (native TypeScript execution and built-in `node:test`, zero `npm install` required)
- **Git**
- *(Optional)* **Python 3 + Playwright Chromium** for running end-to-end browser UI audits (`npm run audit:ui` and `npm run audit:docs`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep `package.json` free of external runtime packages. Every cryptographic primitive (FIPS 180-4 SHA-256, Base58, pure-`BigInt` Ed25519 curve checks), IDL parser, diff engine, SARIF exporter, and MCP `stdio` server must run directly on Node.js 24 built-ins.
2. **100% Node-to-Browser Parity:** Any behavioral update to `src/core/*.ts` must be mirrored in `web/engine.js` and `docs/engine.js`, and fixture updates in `fixtures/` must be synchronized with `web/fixtures.js` and `docs/fixtures.js`. Automated tests enforce exact parity.
3. **Strict Web Security Hygiene:** Both `web/` and `docs/` must remain 100% client-side with zero external CDNs, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`, zero inline `on*` handlers, zero inline `style=` attributes, and subpath-safe `./` relative asset links.
4. **Adversarial Security Test Coverage:** Every new or modified security rule (`AP-SEC-*`) or diff rule (`AP-DIFF-*`) must include both **true-positive exploit fixtures** and **false-positive immunity tests** (including commented-out code, string literals, and hardened constraints).
5. **No Local Paths, Secrets, or Placeholders:** Never commit private keys, credentials, local workstation paths, or unfinished placeholder markers.
6. **AI-Assisted Contributions:** AI-assisted contributions are welcome provided the contributor has reviewed every line, verified cryptographic and security invariants locally, passed all automated tests, and disclosed material AI assistance in the pull request description.

## Local Verification Workflow

Run the full verification suite before opening a pull request:

```bash
# 1. Unit, integration, adversarial security, real stdio MCP E2E & repo hygiene tests
npm test

# 2. Verify JS syntax in web/ and docs/
node --check web/engine.js && node --check web/app.js && node --check docs/engine.js && node --check docs/app.js

# 3. Optional Playwright Chromium UI audits (local web server & GitHub Pages /anchorpulse/ subpath)
npm run audit:ui
npm run audit:docs
```

## Pull Request Process

1. Fork `https://github.com/NGrey9/anchorpulse` and create a focused branch from `main`.
2. Keep pull requests scoped to a single concern with clear, descriptive commit messages.
3. Confirm that CI passes on both `ubuntu-latest` and `windows-latest` under Node.js 24.
4. Update `README.md`, `docs/`, and `CHANGELOG.md` whenever adding CLI flags, MCP tools, security rules, or IDL diff checks.

## Licensing

By contributing to AnchorPulse, you agree that your contributions are licensed under the [MIT License](./LICENSE).

## Security Issues

If you discover a security vulnerability, please follow [SECURITY.md](./SECURITY.md) rather than opening a public issue.
