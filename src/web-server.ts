import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { diffAnchorIdls, formatDiffMarkdown } from './core/idl-diff.ts';
import { parseAnchorIdl } from './core/idl-parser.ts';
import { derivePdaBlueprint } from './core/pda-blueprint.ts';
import { diffReportToSarif, securityReportToSarif } from './core/sarif.ts';
import { formatSecurityMarkdown, scanAnchorSecurity } from './core/security-scanner.ts';
import type { PdaSeedInput } from './core/types.ts';

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WEB_DIR = join(ROOT_DIR, 'web');
const FIXTURES_DIR = join(ROOT_DIR, 'fixtures');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'",
};

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('Request payload exceeds 2 MiB limit');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return JSON.parse(raw || '{}') as Record<string, unknown>;
}

function loadFixturesPayload(): Record<string, string> {
  return {
    secureIdl: readFileSync(join(FIXTURES_DIR, 'vault-secure', 'vault_secure.idl.json'), 'utf8'),
    secureLegacyIdl: readFileSync(
      join(FIXTURES_DIR, 'vault-secure', 'vault_secure_legacy.idl.json'),
      'utf8',
    ),
    secureRust: readFileSync(join(FIXTURES_DIR, 'vault-secure', 'vault_secure.rs'), 'utf8'),
    vulnerableIdl: readFileSync(
      join(FIXTURES_DIR, 'vault-vulnerable', 'vault_vulnerable.idl.json'),
      'utf8',
    ),
    vulnerableRust: readFileSync(
      join(FIXTURES_DIR, 'vault-vulnerable', 'vault_vulnerable.rs'),
      'utf8',
    ),
    stakingPoolV1Idl: readFileSync(
      join(FIXTURES_DIR, 'token2022-staking', 'staking_pool_v1.idl.json'),
      'utf8',
    ),
    stakingPoolV2Idl: readFileSync(
      join(FIXTURES_DIR, 'token2022-staking', 'staking_pool_v2_upgrade.idl.json'),
      'utf8',
    ),
  };
}

export interface WebServerHandle {
  server: Server;
  url: string;
  port: number;
  close: () => Promise<void>;
}

export function startWebServer(options: { port?: number; host?: string } = {}): Promise<WebServerHandle> {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 4789;

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${host}`);
      const pathname = url.pathname;

      if (req.method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, { ok: true, service: 'anchorpulse', version: '1.1.0' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/fixtures') {
        sendJson(res, 200, loadFixturesPayload());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/inspect') {
        const body = await readJsonBody(req);
        const parsed = parseAnchorIdl(body.idlJson ?? body.idl);
        sendJson(res, 200, parsed);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/diff') {
        const body = await readJsonBody(req);
        const report = diffAnchorIdls(body.baseJson ?? body.base, body.targetJson ?? body.target);
        sendJson(res, 200, {
          report,
          markdown: formatDiffMarkdown(report),
          sarif: diffReportToSarif(report),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/scan') {
        const body = await readJsonBody(req);
        const report = scanAnchorSecurity({
          rustSource: typeof body.rustSource === 'string' ? body.rustSource : undefined,
          rustFile: typeof body.rustFile === 'string' ? body.rustFile : 'program.rs',
          idl: body.idlJson ?? body.idl,
          idlFile: typeof body.idlFile === 'string' ? body.idlFile : undefined,
        });
        sendJson(res, 200, {
          report,
          markdown: formatSecurityMarkdown(report),
          sarif: securityReportToSarif(report),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/pda') {
        const body = await readJsonBody(req);
        const result = derivePdaBlueprint(
          String(body.programId ?? ''),
          (body.seeds ?? []) as PdaSeedInput[],
        );
        sendJson(res, 200, result);
        return;
      }

      if (req.method === 'GET' && pathname === '/favicon.ico') {
        res.writeHead(204, SECURITY_HEADERS);
        res.end();
        return;
      }

      if (req.method === 'GET') {
        const safeRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolvedPath = resolve(WEB_DIR, safeRel);
        if (!resolvedPath.startsWith(WEB_DIR)) {
          sendJson(res, 403, { error: 'Forbidden path' });
          return;
        }
        try {
          const data = readFileSync(resolvedPath);
          const mime = MIME_TYPES[extname(resolvedPath)] ?? 'application/octet-stream';
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': mime,
            'Content-Length': data.length,
          });
          res.end(data);
          return;
        } catch {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
      }

      sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      sendJson(res, 400, { error: (err as Error).message });
    }
  });

  return new Promise((resolvePromise, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : port;
      resolvePromise({
        server,
        port: boundPort,
        url: `http://${host}:${boundPort}`,
        close: () =>
          new Promise<void>((done, fail) => {
            server.close((e) => (e ? fail(e) : done()));
          }),
      });
    });
  });
}
