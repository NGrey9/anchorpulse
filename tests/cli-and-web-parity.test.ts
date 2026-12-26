import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { diffAnchorIdls } from '../src/core/idl-diff.ts';
import { parseAnchorIdl } from '../src/core/idl-parser.ts';
import { derivePdaBlueprint } from '../src/core/pda-blueprint.ts';
import { scanAnchorSecurity } from '../src/core/security-scanner.ts';
import { startWebServer } from '../src/web-server.ts';
import * as webEngine from '../web/engine.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'src', 'cli.ts');
const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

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

function assertBalancedHtml(html: string, label: string): void {
  assert.match(html, /^<!DOCTYPE html>/i, `${label}: missing DOCTYPE`);
  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style></style>');

  const stack: string[] = [];
  const tagRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]*?)?\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(cleaned)) !== null) {
    const full = m[0];
    const tag = m[1]!.toLowerCase();
    if (VOID_TAGS.has(tag) || full.endsWith('/>')) continue;
    if (full.startsWith('</')) {
      assert.ok(stack.length > 0, `${label}: unexpected closing </${tag}>`);
      const popped = stack.pop();
      assert.equal(popped, tag, `${label}: mismatched </${tag}>, expected </${popped}>`);
    } else {
      stack.push(tag);
    }
  }
  assert.deepEqual(stack, [], `${label}: unclosed HTML tags: ${stack.join(', ')}`);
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
  it('produces identical results between src/core/*.ts and web/engine.js', () => {
    const secIdl = readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.idl.json'), 'utf8');
    const vulnIdl = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json'), 'utf8');
    const vulnRs = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'), 'utf8');

    const nodeIdl = parseAnchorIdl(secIdl);
    const webIdl = webEngine.parseAnchorIdl(secIdl);
    assert.deepEqual(webIdl.summary, nodeIdl.summary);

    const nodeDiff = diffAnchorIdls(secIdl, vulnIdl);
    const webDiff = webEngine.diffAnchorIdls(secIdl, vulnIdl);
    assert.deepEqual(webDiff.counts, nodeDiff.counts);

    const nodeScan = scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    const webScan = webEngine.scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    assert.deepEqual(webScan.counts, nodeScan.counts);
    assert.deepEqual(
      webScan.findings.map((f: { ruleId: string; line: number }) => `${f.ruleId}:${f.line}`),
      nodeScan.findings.map((f) => `${f.ruleId}:${f.line}`),
    );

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

describe('Zero-Slop, OpenSSF Governance, GitHub Pages docs/ & Hygiene Audit', () => {
  it('contains zero placeholders, zero secret literals, zero local leaks, and zero unsafe DOM patterns', () => {
    const files = walkFiles(ROOT);
    assert.ok(files.length >= 25);

    const forbiddenPatterns: Array<{ name: string; re: RegExp }> = [
      { name: 'placeholder token', re: new RegExp('\\b' + ['YO', 'UR_'].join('') + '[A-Z0-9_]+') },
      { name: 'unfinished marker', re: new RegExp('\\b(?:' + ['TO', 'DO'].join('') + '|' + ['TB', 'D'].join('') + '|' + ['FIX', 'ME'].join('') + ')\\b') },
      { name: 'github token literal', re: new RegExp(['ghp', '_'].join('') + '[A-Za-z0-9]{20,}') },
      { name: 'api key literal', re: new RegExp(['sk', '-'].join('') + '[A-Za-z0-9]{20,}') },
      { name: 'aws key literal', re: new RegExp(['AK', 'IA'].join('') + '[0-9A-Z]{16}') },
      { name: 'local workspace leak', re: new RegExp(['Make', 'Moneyv2'].join(''), 'i') },
      { name: 'windows user path', re: new RegExp(['C:', '\\\\', 'Users'].join(''), 'i') },
      { name: 'local project path', re: new RegExp(['d:', '\\\\', 'projects'].join(''), 'i') },
      { name: 'internal tracks path', re: new RegExp(['tra', 'cks/'].join(''), 'i') },
      { name: 'fabricated polar link', re: new RegExp(['buy\\.po', 'lar\\.sh/'].join(''), 'i') },
    ];

    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      for (const { name, re } of forbiddenPatterns) {
        assert.equal(re.test(text), false, `Forbidden pattern (${name}) matched in ${file}`);
      }
    }

    // OpenSSF governance & GitHub Pages required files
    const requiredFiles = [
      'LICENSE',
      'README.md',
      'SECURITY.md',
      'CONTRIBUTING.md',
      'CHANGELOG.md',
      '.gitignore',
      '.github/workflows/ci.yml',
      'docs/.nojekyll',
      'docs/index.html',
      'docs/styles.css',
      'docs/engine.js',
      'docs/fixtures.js',
      'docs/app.js',
      'docs/favicon.svg',
      'docs/privacy.html',
    ];
    for (const rel of requiredFiles) {
      assert.ok(existsSync(join(ROOT, rel)), `Missing required repository file: ${rel}`);
    }
    assert.equal(statSync(join(ROOT, 'docs/.nojekyll')).size, 0, 'docs/.nojekyll must be 0 bytes');

    // Byte-for-byte parity between web/ and docs/ browser bundles
    for (const asset of ['engine.js', 'fixtures.js', 'app.js', 'favicon.svg']) {
      assert.equal(
        readFileSync(join(ROOT, 'docs', asset), 'utf8'),
        readFileSync(join(ROOT, 'web', asset), 'utf8'),
        `docs/${asset} must match web/${asset}`,
      );
    }

    // Strict Web UI & GitHub Pages docs/ security audit
    const webHtml = readFileSync(join(ROOT, 'web/index.html'), 'utf8');
    const webApp = readFileSync(join(ROOT, 'web/app.js'), 'utf8');
    const webEngineSrc = readFileSync(join(ROOT, 'web/engine.js'), 'utf8');
    const webCss = readFileSync(join(ROOT, 'web/styles.css'), 'utf8');
    const docsIndexHtml = readFileSync(join(ROOT, 'docs/index.html'), 'utf8');
    const docsPrivacyHtml = readFileSync(join(ROOT, 'docs/privacy.html'), 'utf8');
    const docsCss = readFileSync(join(ROOT, 'docs/styles.css'), 'utf8');

    assertBalancedHtml(webHtml, 'web/index.html');
    assertBalancedHtml(docsIndexHtml, 'docs/index.html');
    assertBalancedHtml(docsPrivacyHtml, 'docs/privacy.html');

    for (const [name, html] of [
      ['web/index.html', webHtml],
      ['docs/index.html', docsIndexHtml],
      ['docs/privacy.html', docsPrivacyHtml],
    ] as const) {
      assert.equal(/\bon[a-z]+\s*=/i.test(html), false, `Inline event handler found in ${name}`);
      assert.equal(/\bstyle\s*=/i.test(html), false, `Inline style= found in ${name}`);
      assert.equal(/<script\b[^>]*src="https?:/i.test(html), false, `External script CDN found in ${name}`);
      assert.equal(/<link\b[^>]*href="https?:/i.test(html), false, `External link CDN found in ${name}`);
      assert.equal(/\b(href|src)="\/[^/]/i.test(html), false, `Root-absolute asset link breaks /anchorpulse/ subpath in ${name}`);
    }

    assert.equal(/https?:\/\//i.test(webHtml), false, 'External URL/CDN found in web/index.html');
    assert.equal(/https?:\/\//i.test(webCss), false, 'External URL/CDN found in web/styles.css');
    assert.equal(/https?:\/\//i.test(docsCss), false, 'External URL/CDN found in docs/styles.css');
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(webApp), false);
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(webEngineSrc), false);
  });

  it('keeps README.md AP-SEC-001..008 severity and CWE table in exact sync with scanner output', () => {
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
    const vulnRs = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'), 'utf8');
    const vulnIdl = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json'), 'utf8');

    const scan = scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    const webScan = webEngine.scanAnchorSecurity({ rustSource: vulnRs, idl: vulnIdl });
    const runtimeByRule = new Map<string, { severity: string; cwe: string }>();
    for (const f of scan.findings) {
      if (!runtimeByRule.has(f.ruleId)) {
        runtimeByRule.set(f.ruleId, { severity: f.severity, cwe: f.cwe });
      }
    }
    assert.equal(runtimeByRule.size, 8, 'Expected all 8 AP-SEC rules on vault_vulnerable.rs');

    for (const f of webScan.findings as Array<{ ruleId: string; severity: string; cwe: string }>) {
      const nodeMeta = runtimeByRule.get(f.ruleId);
      assert.ok(nodeMeta, `Unexpected web rule ${f.ruleId}`);
      assert.equal(f.cwe, nodeMeta.cwe, `web/engine.js CWE mismatch for ${f.ruleId}`);
      assert.equal(f.severity, nodeMeta.severity, `web/engine.js severity mismatch for ${f.ruleId}`);
    }

    for (let i = 1; i <= 8; i++) {
      const ruleId = `AP-SEC-00${i}`;
      const expected = runtimeByRule.get(ruleId)!;
      const rowMatch = readme.match(
        new RegExp(`^\\|\\s*\`${ruleId}\`\\s*\\|\\s*\`([A-Z]+)\`\\s*\\|\\s*\`(CWE-\\d+)\`\\s*\\|`, 'm'),
      );
      assert.ok(rowMatch, `README.md missing table row for ${ruleId}`);
      assert.equal(rowMatch[1], expected.severity, `README.md severity mismatch for ${ruleId}`);
      assert.equal(rowMatch[2], expected.cwe, `README.md CWE mismatch for ${ruleId}`);
    }
  });
});
