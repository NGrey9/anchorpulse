import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const MCP_SCRIPT = join(ROOT, 'src', 'mcp-server.ts');

class McpTestClient {
  proc: ChildProcessWithoutNullStreams;
  pending: Map<number, (msg: Record<string, unknown>) => void> = new Map();
  unsolicited: Record<string, unknown>[] = [];
  rawStdoutLines: string[] = [];
  stderrChunks: string[] = [];

  constructor() {
    this.proc = spawn(process.execPath, [MCP_SCRIPT], {
      cwd: ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const rl = createInterface({ input: this.proc.stdout });
    rl.on('line', (line) => {
      this.rawStdoutLines.push(line);
      const parsed = JSON.parse(line) as Record<string, unknown>;
      const id = parsed.id;
      if (typeof id === 'number' && this.pending.has(id)) {
        const resolver = this.pending.get(id)!;
        this.pending.delete(id);
        resolver(parsed);
      } else {
        this.unsolicited.push(parsed);
      }
    });
    this.proc.stderr.on('data', (chunk) => {
      this.stderrChunks.push(chunk.toString('utf8'));
    });
  }

  request(id: number, method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timeout waiting for MCP response id=${id} method=${method}`));
      }, 5000);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolvePromise(msg);
      });
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      this.proc.stdin.write(payload + '\n');
    });
  }

  notify(method: string, params?: Record<string, unknown>): void {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  sendRaw(line: string): Promise<Record<string, unknown>> {
    return new Promise((resolvePromise, reject) => {
      const before = this.unsolicited.length;
      this.proc.stdin.write(line + '\n');
      const start = Date.now();
      const poll = setInterval(() => {
        if (this.unsolicited.length > before) {
          clearInterval(poll);
          resolvePromise(this.unsolicited[this.unsolicited.length - 1]!);
        } else if (Date.now() - start > 3000) {
          clearInterval(poll);
          reject(new Error('Timeout waiting for error response'));
        }
      }, 15);
    });
  }

  async close(): Promise<void> {
    this.proc.stdin.end();
    await new Promise<void>((res) => {
      this.proc.once('exit', () => res());
      setTimeout(() => {
        this.proc.kill();
        res();
      }, 1500);
    });
  }
}

describe('AnchorPulse Native stdio MCP Server E2E (Real Subprocess)', () => {
  it('completes MCP lifecycle and executes all 4 tools + protocol error handling over stdio', async () => {
    const client = new McpTestClient();
    try {
      // 1. Handshake
      const init = await client.request(1, 'initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'e2e-harness', version: '1.0.0' },
      });
      const initResult = init.result as Record<string, unknown>;
      assert.equal(initResult.protocolVersion, '2024-11-05');
      assert.deepEqual(initResult.serverInfo, { name: 'anchorpulse-mcp', version: '1.1.0' });

      client.notify('notifications/initialized');
      const ping = await client.request(2, 'ping');
      assert.deepEqual(ping.result, {});

      // 2. tools/list
      const listed = await client.request(3, 'tools/list');
      const tools = ((listed.result as Record<string, unknown>).tools as Array<{ name: string }>);
      assert.deepEqual(
        tools.map((t) => t.name),
        ['inspect_idl', 'diff_idl', 'scan_anchor_security', 'derive_pda_blueprint'],
      );

      // 3. Tool 1: inspect_idl
      const inspectResp = await client.request(4, 'tools/call', {
        name: 'inspect_idl',
        arguments: { idlPath: 'fixtures/vault-secure/vault_secure.idl.json' },
      });
      const inspectData = JSON.parse(
        ((inspectResp.result as { content: Array<{ text: string }> }).content[0]!).text,
      );
      assert.equal(inspectData.name, 'treasury_vault');
      assert.equal(inspectData.summary.discriminatorMismatches, 0);
      assert.equal(inspectData.accounts[0].rentExemptLamports, 1_287_600);
      assert.equal(inspectData.instructions[0].discriminatorHex, '30bfa32c47813fa4');

      // 4. Tool 2: diff_idl (Token-2022 Staking Pool v1 -> v2 in SARIF 2.1.0 format)
      const diffResp = await client.request(5, 'tools/call', {
        name: 'diff_idl',
        arguments: {
          basePath: 'fixtures/token2022-staking/staking_pool_v1.idl.json',
          targetPath: 'fixtures/token2022-staking/staking_pool_v2_upgrade.idl.json',
          format: 'sarif',
        },
      });
      const diffSarif = JSON.parse(
        ((diffResp.result as { content: Array<{ text: string }> }).content[0]!).text,
      );
      assert.equal(diffSarif.version, '2.1.0');
      assert.ok(diffSarif.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'AP-DIFF-005'));
      assert.ok(diffSarif.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'AP-DIFF-009'));

      // 5. Tool 3: scan_anchor_security
      const scanResp = await client.request(6, 'tools/call', {
        name: 'scan_anchor_security',
        arguments: {
          rustPath: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
          idlPath: 'fixtures/vault-vulnerable/vault_vulnerable.idl.json',
          format: 'json',
        },
      });
      const scanData = JSON.parse(
        ((scanResp.result as { content: Array<{ text: string }> }).content[0]!).text,
      );
      assert.equal(scanData.passed, false);
      assert.ok(scanData.counts.total >= 8);

      // 6. Tool 4: derive_pda_blueprint (Real Mainnet WSOL Metadata PDA)
      const pdaResp = await client.request(7, 'tools/call', {
        name: 'derive_pda_blueprint',
        arguments: {
          programId: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s',
          seeds: [
            { kind: 'utf8', value: 'metadata', label: 'prefix' },
            { kind: 'pubkey', value: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s', label: 'meta' },
            { kind: 'pubkey', value: 'So11111111111111111111111111111111111111112', label: 'mint' },
          ],
        },
      });
      const pdaData = JSON.parse(
        ((pdaResp.result as { content: Array<{ text: string }> }).content[0]!).text,
      );
      assert.equal(pdaData.pdaAddress, '6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X');
      assert.equal(pdaData.canonicalBump, 255);

      // 7. Error handling: unknown method, invalid tool argument, parse error
      const unknownMethod = await client.request(8, 'resources/nonexistent');
      assert.equal((unknownMethod.error as { code: number }).code, -32601);

      const badPda = await client.request(9, 'tools/call', {
        name: 'derive_pda_blueprint',
        arguments: { programId: 'bad-key', seeds: [{ kind: 'utf8', value: 'x' }] },
      });
      assert.equal((badPda.result as { isError?: boolean }).isError, true);

      const parseErr = await client.sendRaw('{broken-json');
      assert.equal((parseErr.error as { code: number }).code, -32700);

      // Confirm zero stderr errors and strict JSON-only stdout
      assert.equal(client.stderrChunks.join(''), '');
      assert.ok(client.rawStdoutLines.length >= 9);
    } finally {
      await client.close();
    }
  });

  it('ships valid Official MCP Registry server.json (2025-12-11), glama.json, non-root Dockerfile/.dockerignore & SHA-pinned GHCR/OIDC workflows', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { version: string };
    assert.ok(!existsSync(join(ROOT, 'pro-pack')), 'Commercial pro-pack/ must not exist in public MIT repo');
    assert.ok(!existsSync(join(ROOT, 'pro-packs')), 'Commercial pro-packs/ must not exist in public MIT repo');
    const rootFiles = readdirSync(ROOT);
    assert.equal(
      rootFiles.some((f) => f.endsWith('.zip')),
      false,
      'Public MIT repo must not contain root .zip archives',
    );

    const serverJson = JSON.parse(readFileSync(join(ROOT, 'server.json'), 'utf8')) as {
      $schema: string;
      name: string;
      title: string;
      description: string;
      version: string;
      websiteUrl: string;
      repository: { url: string; source: string; id: string };
      packages: Array<Record<string, unknown>>;
    };
    assert.equal(serverJson.$schema, 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json');
    assert.equal(serverJson.name, 'io.github.NGrey9/anchorpulse');
    assert.equal(serverJson.version, pkg.version);
    assert.ok(serverJson.description.length >= 1 && serverJson.description.length <= 100);
    assert.equal(serverJson.websiteUrl, 'https://ngrey9.github.io/anchorpulse/');
    assert.deepEqual(serverJson.repository, {
      url: 'https://github.com/NGrey9/anchorpulse',
      source: 'github',
      id: '1512256777',
    });
    const ociPkg = serverJson.packages[0];
    assert.ok(ociPkg, 'server.json must include an OCI package entry');
    assert.equal(ociPkg.registryType, 'oci');
    assert.equal(ociPkg.identifier, `ghcr.io/ngrey9/anchorpulse:v${pkg.version}`);
    assert.equal(ociPkg.runtimeHint, 'docker');
    assert.deepEqual(ociPkg.transport, { type: 'stdio' });
    assert.equal('registryBaseUrl' in ociPkg, false);
    assert.equal('version' in ociPkg, false);
    assert.equal('fileSha256' in ociPkg, false);

    const glamaJson = JSON.parse(readFileSync(join(ROOT, 'glama.json'), 'utf8')) as {
      $schema: string;
      maintainers: string[];
    };
    assert.equal(glamaJson.$schema, 'https://glama.ai/mcp/schemas/server.json');
    assert.deepEqual(glamaJson.maintainers, ['NGrey9']);

    const dockerfile = readFileSync(join(ROOT, 'Dockerfile'), 'utf8');
    assert.match(dockerfile, /^FROM node:24-alpine\b/m);
    assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/anchorpulse"'));
    assert.match(dockerfile, /^USER anchorpulse\b/m);
    assert.match(dockerfile, /^CMD \["node", "src\/mcp-server\.ts"\]\s*$/m);

    const dockerignore = readFileSync(join(ROOT, '.dockerignore'), 'utf8');
    for (const item of ['.git', '.github', 'docs', 'web', 'tests', 'pro-pack', 'pro-packs', '*.zip', '.env']) {
      assert.ok(dockerignore.split(/\r?\n/).some((line) => line.trim() === item), `.dockerignore missing ${item}`);
    }

    for (const wfName of ['ghcr.yml', 'mcp-registry-publish.yml']) {
      const yml = readFileSync(join(ROOT, '.github', 'workflows', wfName), 'utf8');
      assert.equal(yml.includes('\t'), false, `${wfName} must not contain tabs`);
      assert.match(yml, /\bworkflow_dispatch:/);
      const uses = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1] ?? '');
      assert.ok(uses.length >= 3, `${wfName} expected >= 3 pinned actions`);
      for (const ref of uses) {
        assert.match(ref, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `Unpinned action in ${wfName}: ${ref}`);
      }
    }
  });
});
