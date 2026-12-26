import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { diffAnchorIdls } from '../src/core/idl-diff.ts';
import { parseAnchorIdl } from '../src/core/idl-parser.ts';
import { derivePdaBlueprint } from '../src/core/pda-blueprint.ts';
import {
  formatSecurityMarkdown,
  generateAutoFixPreview,
  scanAnchorSecurity,
  SECURITY_RULE_CWE,
} from '../src/core/security-scanner.ts';
import { startWebServer } from '../src/web-server.ts';
import * as webEngine from '../web/engine.js';
import { EMBEDDED_FIXTURES } from '../web/fixtures.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'src', 'cli.ts');

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === '.git') continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

describe('CLI Subprocess Behavior & CI Exit Codes', () => {
  it('returns exit 0 on secure vault scan and exit 2 on vulnerable scan with --fail-on-findings', () => {
    const okOut = execFileSync(
      process.execPath,
      [
        CLI,
        'scan',
        'fixtures/vault-secure/vault_secure.rs',
        '--idl',
        'fixtures/vault-secure/vault_secure.idl.json',
        '--fail-on-findings',
      ],
      { cwd: ROOT, encoding: 'utf8' },
    );
    const okReport = JSON.parse(okOut);
    assert.equal(okReport.passed, true);

    let failCode = 0;
    try {
      execFileSync(
        process.execPath,
        [
          CLI,
          'scan',
          'fixtures/vault-vulnerable/vault_vulnerable.rs',
          '--fail-on-findings',
        ],
        { cwd: ROOT, encoding: 'utf8' },
      );
    } catch (err) {
      failCode = (err as { status?: number }).status ?? 1;
    }
    assert.equal(failCode, 2);
  });

  it('returns exit 2 on breaking IDL diff with --fail-on-breaking', () => {
    let diffExit = 0;
    try {
      execFileSync(
        process.execPath,
        [
          CLI,
          'diff',
          'fixtures/vault-secure/vault_secure.idl.json',
          'fixtures/vault-vulnerable/vault_vulnerable.idl.json',
          '--fail-on-breaking',
        ],
        { cwd: ROOT, encoding: 'utf8' },
      );
    } catch (err) {
      diffExit = (err as { status?: number }).status ?? 1;
    }
    assert.equal(diffExit, 2);
  });
});

describe('Node Core vs Browser Engine 100% Parity & Local Web Server API', () => {
  it('produces identical results between src/core/*.ts and web/engine.js (IDL, Rent, Diff, 8/8 CWE, Auto-Fix, PDA)', () => {
    const secIdl = readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.idl.json'), 'utf8');
    const vulnIdl = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json'), 'utf8');
    const vulnRs = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'), 'utf8');
    const stakingV1 = readFileSync(join(ROOT, 'fixtures/token2022-staking/staking_pool_v1.idl.json'), 'utf8');
    const stakingV2 = readFileSync(join(ROOT, 'fixtures/token2022-staking/staking_pool_v2_upgrade.idl.json'), 'utf8');

    assert.deepEqual(webEngine.SECURITY_RULE_CWE, SECURITY_RULE_CWE);

    const nodeIdl = parseAnchorIdl(secIdl);
    const webIdl = webEngine.parseAnchorIdl(secIdl);
    assert.deepEqual(webIdl.summary, nodeIdl.summary);
    assert.equal(webIdl.accounts[0].rentExemptLamports, nodeIdl.accounts[0]?.rentExemptLamports);
    assert.equal(webIdl.accounts[0].rentExemptSol, nodeIdl.accounts[0]?.rentExemptSol);
    assert.equal(webIdl.instructions[0].discriminatorHex, nodeIdl.instructions[0]?.discriminatorHex);
    assert.equal(webIdl.instructions[0].accounts[0].isInit, nodeIdl.instructions[0]?.accounts[0]?.isInit);

    const nodeDiff = diffAnchorIdls(secIdl, vulnIdl);
    const webDiff = webEngine.diffAnchorIdls(secIdl, vulnIdl);
    assert.deepEqual(webDiff.counts, nodeDiff.counts);

    const nodeStakingDiff = diffAnchorIdls(stakingV1, stakingV2);
    const webStakingDiff = webEngine.diffAnchorIdls(
      EMBEDDED_FIXTURES.stakingPoolV1Idl,
      EMBEDDED_FIXTURES.stakingPoolV2Idl,
    );
    assert.deepEqual(webStakingDiff.counts, nodeStakingDiff.counts);
    assert.equal(webStakingDiff.hasSecurityRegressions, true);

    const nodeScan = scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    const webScan = webEngine.scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    assert.deepEqual(webScan.counts, nodeScan.counts);
    assert.deepEqual(
      webScan.findings.map((f: { ruleId: string; cwe: string; line: number }) => `${f.ruleId}:${f.cwe}:${f.line}`),
      nodeScan.findings.map((f) => `${f.ruleId}:${f.cwe}:${f.line}`),
    );
    assert.equal(webEngine.formatSecurityMarkdown(webScan), formatSecurityMarkdown(nodeScan));

    const nodeAutoFix = generateAutoFixPreview(vulnRs, nodeScan);
    const webAutoFix = webEngine.generateAutoFixPreview(vulnRs, webScan);
    assert.equal(webAutoFix.patchedSource, nodeAutoFix.patchedSource);
    assert.deepEqual(webAutoFix.appliedRuleIds, nodeAutoFix.appliedRuleIds);
    const webRescan = webEngine.scanAnchorSecurity({ rustSource: webAutoFix.patchedSource });
    assert.equal(webRescan.passed, true);
    assert.equal(webRescan.counts.total, 0);

    const nodePda = derivePdaBlueprint('metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s', [
      { kind: 'utf8', value: 'metadata' },
      { kind: 'pubkey', value: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s' },
      { kind: 'pubkey', value: 'So11111111111111111111111111111111111111112' },
    ]);
    const webPda = webEngine.derivePdaBlueprint('metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s', [
      { kind: 'utf8', value: 'metadata' },
      { kind: 'pubkey', value: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s' },
      { kind: 'pubkey', value: 'So11111111111111111111111111111111111111112' },
    ]);
    assert.equal(webPda.pdaAddress, nodePda.pdaAddress);
    assert.equal(webPda.canonicalBump, nodePda.canonicalBump);
  });

  it('keeps embedded web/fixtures.js synchronized with on-disk fixtures/ files', () => {
    const diskStakingV1 = JSON.parse(readFileSync(join(ROOT, 'fixtures/token2022-staking/staking_pool_v1.idl.json'), 'utf8'));
    const diskStakingV2 = JSON.parse(readFileSync(join(ROOT, 'fixtures/token2022-staking/staking_pool_v2_upgrade.idl.json'), 'utf8'));
    assert.deepEqual(JSON.parse(EMBEDDED_FIXTURES.stakingPoolV1Idl), diskStakingV1);
    assert.deepEqual(JSON.parse(EMBEDDED_FIXTURES.stakingPoolV2Idl), diskStakingV2);
    assert.equal(
      EMBEDDED_FIXTURES.vulnerableRust.replace(/\r\n/g, '\n').trim(),
      readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'), 'utf8').replace(/\r\n/g, '\n').trim(),
    );
    assert.equal(
      EMBEDDED_FIXTURES.secureRust.replace(/\r\n/g, '\n').trim(),
      readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.rs'), 'utf8').replace(/\r\n/g, '\n').trim(),
    );
  });

  it('serves Local Web Explorer UI and JSON APIs with strict CSP headers', async () => {
    const srv = await startWebServer({ port: 0, host: '127.0.0.1' });
    try {
      const health = await fetch(`${srv.url}/api/health`);
      assert.equal(health.status, 200);
      assert.ok(health.headers.get('content-security-policy')?.includes("script-src 'self'"));
      const hJson = (await health.json()) as { ok: boolean };
      assert.equal(hJson.ok, true);

      const page = await fetch(`${srv.url}/`);
      assert.equal(page.status, 200);
      const html = await page.text();
      assert.match(html, /AnchorPulse/);

      const pdaRes = await fetch(`${srv.url}/api/pda`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          programId: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s',
          seeds: [
            { kind: 'utf8', value: 'metadata' },
            { kind: 'pubkey', value: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s' },
            { kind: 'pubkey', value: 'So11111111111111111111111111111111111111112' },
          ],
        }),
      });
      assert.equal(pdaRes.status, 200);
      const pdaBody = (await pdaRes.json()) as { pdaAddress: string };
      assert.equal(pdaBody.pdaAddress, '6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X');
    } finally {
      await srv.close();
    }
  });
});

describe('Zero-Slop, Zero-Placeholder, Zero-Secret, Zero-Unsafe-DOM Repository Audit', () => {
  it('contains zero placeholders, zero secret literals, zero external CDNs, and zero unsafe DOM patterns', () => {
    const files = walkFiles(ROOT);
    assert.ok(files.length >= 15);

    const selfFile = resolve(fileURLToPath(import.meta.url));
    const forbiddenPlaceholders = [/\bYOUR_[A-Z0-9_]+/, /\bTODO\b/, /\bTBD\b/];
    const secretLiterals = [/ghp_[A-Za-z0-9]{20,}/, /sk-[A-Za-z0-9]{20,}/, /AKIA[0-9A-Z]{16}/];
    const localLeak = [/MakeMoneyv2/, /C:\\Users\\/i];

    for (const file of files) {
      if (resolve(file) === selfFile) continue;
      const text = readFileSync(file, 'utf8');
      for (const re of [...forbiddenPlaceholders, ...secretLiterals, ...localLeak]) {
        assert.equal(re.test(text), false, `Forbidden pattern ${re} matched in ${file}`);
      }
    }

    // Strict Web UI audit (and byte-identical docs/ check when docs/ exists)
    const webHtml = readFileSync(join(ROOT, 'web/index.html'), 'utf8');
    const webApp = readFileSync(join(ROOT, 'web/app.js'), 'utf8');
    const webEngineSrc = readFileSync(join(ROOT, 'web/engine.js'), 'utf8');
    const webCss = readFileSync(join(ROOT, 'web/styles.css'), 'utf8');

    assert.equal(/\bon[a-z]+\s*=/i.test(webHtml), false, 'Inline event handler found in index.html');
    assert.equal(/\bstyle\s*=/i.test(webHtml), false, 'Inline style= found in index.html');
    assert.equal(/https?:\/\//i.test(webHtml), false, 'External URL/CDN found in index.html');
    assert.equal(/https?:\/\//i.test(webCss), false, 'External URL/CDN found in styles.css');
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(webApp), false);
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(webEngineSrc), false);

    if (existsSync(join(ROOT, 'docs'))) {
      for (const fname of ['index.html', 'styles.css', 'app.js', 'engine.js', 'fixtures.js', 'favicon.svg', 'privacy.html']) {
        const wBuf = readFileSync(join(ROOT, 'web', fname));
        const dBuf = readFileSync(join(ROOT, 'docs', fname));
        assert.equal(Buffer.compare(wBuf, dBuf), 0, `web/${fname} and docs/${fname} must be byte-identical`);
      }
    }
  });
});
