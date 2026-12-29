#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { diffAnchorIdls, formatDiffMarkdown } from './core/idl-diff.ts';
import { parseAnchorIdl } from './core/idl-parser.ts';
import { derivePdaBlueprint } from './core/pda-blueprint.ts';
import { diffReportToSarif, securityReportToSarif } from './core/sarif.ts';
import { formatSecurityMarkdown, scanAnchorSecurity } from './core/security-scanner.ts';
import type { PdaSeedInput } from './core/types.ts';

interface JsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const SERVER_INFO = {
  name: 'anchorpulse-mcp',
  version: '1.1.0',
};

const PROTOCOL_VERSION = '2024-11-05';

export const MCP_TOOLS = [
  {
    name: 'inspect_idl',
    description:
      'Parse and normalize a Solana Anchor IDL (v0.30+ or legacy v0.28/v0.29), verify 8-byte SHA-256 discriminators, calculate struct byte layouts, and list instruction signer/writable/PDA matrices.',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        idlPath: {
          type: 'string',
          description: 'Local file path to an Anchor IDL JSON file.',
        },
        idlJson: {
          type: 'string',
          description: 'Raw Anchor IDL JSON string (alternative to idlPath).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'diff_idl',
    description:
      'Compare a base Anchor IDL against a target Anchor IDL to detect breaking changes (program address, discriminator changes, account reordering, dropped signer regressions, writable/arg/PDA/layout changes) with JSON, Markdown, or SARIF 2.1.0 output.',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        basePath: { type: 'string', description: 'Path to base Anchor IDL JSON.' },
        baseJson: { type: 'string', description: 'Raw base Anchor IDL JSON string.' },
        targetPath: { type: 'string', description: 'Path to target Anchor IDL JSON.' },
        targetJson: { type: 'string', description: 'Raw target Anchor IDL JSON string.' },
        format: {
          type: 'string',
          enum: ['json', 'markdown', 'sarif'],
          description: 'Output format (default: json).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'scan_anchor_security',
    description:
      'Run AnchorPulse 8-rule static security pre-flight analysis on Anchor Rust (.rs) source with optional IDL cross-check (missing Signer, missing /// CHECK:, missing has_one/owner check, init_if_needed risk, arbitrary CPI invoke, unchecked arithmetic, manual close revival, non-canonical PDA bump).',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        rustPath: { type: 'string', description: 'Path to Anchor Rust .rs source file.' },
        rustSource: { type: 'string', description: 'Raw Anchor Rust source code string.' },
        idlPath: { type: 'string', description: 'Optional path to matching Anchor IDL JSON for cross-check.' },
        idlJson: { type: 'string', description: 'Optional raw Anchor IDL JSON string for cross-check.' },
        format: {
          type: 'string',
          enum: ['json', 'markdown', 'sarif'],
          description: 'Output format (default: json).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'derive_pda_blueprint',
    description:
      'Derive a canonical Solana Program Derived Address (PDA) and canonical bump (0..255) locally using SHA-256 + Ed25519 off-curve verification, and emit ready-to-use Anchor Rust & @solana/web3.js TypeScript snippets.',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['programId', 'seeds'],
      properties: {
        programId: {
          type: 'string',
          description: 'Base58 Solana program ID (32 bytes).',
        },
        seeds: {
          type: 'array',
          minItems: 1,
          maxItems: 15,
          description: 'Ordered PDA seed descriptors.',
          items: {
            type: 'object',
            required: ['kind', 'value'],
            properties: {
              kind: {
                type: 'string',
                enum: ['utf8', 'hex', 'pubkey', 'u8', 'u16le', 'u32le', 'u64le', 'bytes'],
              },
              value: {
                description: 'Seed value matching the specified kind.',
              },
              label: {
                type: 'string',
                description: 'Optional human-readable label for Rust codegen.',
              },
            },
            additionalProperties: false,
          },
        },
      },
      additionalProperties: false,
    },
  },
] as const;

function resolveTextInput(
  filePath: unknown,
  inlineText: unknown,
  fieldLabel: string,
): { content: string; sourceName: string } {
  if (typeof inlineText === 'string' && inlineText.trim().length > 0) {
    return { content: inlineText, sourceName: `inline:${fieldLabel}` };
  }
  if (typeof filePath === 'string' && filePath.trim().length > 0) {
    const abs = resolve(filePath);
    return { content: readFileSync(abs, 'utf8'), sourceName: filePath };
  }
  throw new Error(`Missing required ${fieldLabel} input (provide inline content or file path).`);
}

export function executeMcpTool(
  name: string,
  args: Record<string, unknown>,
): { content: Array<{ type: 'text'; text: string }>; structuredContent?: unknown; isError?: boolean } {
  try {
    switch (name) {
      case 'inspect_idl': {
        const { content } = resolveTextInput(args.idlPath, args.idlJson, 'idl');
        const parsed = parseAnchorIdl(content);
        return {
          content: [{ type: 'text', text: JSON.stringify(parsed, null, 2) }],
          structuredContent: parsed,
        };
      }
      case 'diff_idl': {
        const base = resolveTextInput(args.basePath, args.baseJson, 'base IDL');
        const target = resolveTextInput(args.targetPath, args.targetJson, 'target IDL');
        const format = typeof args.format === 'string' ? args.format : 'json';
        const report = diffAnchorIdls(base.content, target.content);

        if (format === 'markdown') {
          return {
            content: [{ type: 'text', text: formatDiffMarkdown(report) }],
            structuredContent: report,
          };
        }
        if (format === 'sarif') {
          const sarif = diffReportToSarif(report, target.sourceName);
          return {
            content: [{ type: 'text', text: JSON.stringify(sarif, null, 2) }],
            structuredContent: sarif,
          };
        }
        return {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          structuredContent: report,
        };
      }
      case 'scan_anchor_security': {
        const hasRust =
          (typeof args.rustSource === 'string' && args.rustSource.trim().length > 0) ||
          (typeof args.rustPath === 'string' && args.rustPath.trim().length > 0);
        const hasIdl =
          (typeof args.idlJson === 'string' && args.idlJson.trim().length > 0) ||
          (typeof args.idlPath === 'string' && args.idlPath.trim().length > 0);

        if (!hasRust && !hasIdl) {
          throw new Error('Provide rustPath/rustSource and/or idlPath/idlJson.');
        }

        const rustData = hasRust
          ? resolveTextInput(args.rustPath, args.rustSource, 'rust')
          : undefined;
        const idlData = hasIdl
          ? resolveTextInput(args.idlPath, args.idlJson, 'idl')
          : undefined;
        const format = typeof args.format === 'string' ? args.format : 'json';

        const report = scanAnchorSecurity({
          rustSource: rustData?.content,
          rustFile: rustData?.sourceName,
          idl: idlData?.content,
          idlFile: idlData?.sourceName,
        });

        if (format === 'markdown') {
          return {
            content: [{ type: 'text', text: formatSecurityMarkdown(report) }],
            structuredContent: report,
          };
        }
        if (format === 'sarif') {
          const sarif = securityReportToSarif(report);
          return {
            content: [{ type: 'text', text: JSON.stringify(sarif, null, 2) }],
            structuredContent: sarif,
          };
        }
        return {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          structuredContent: report,
        };
      }
      case 'derive_pda_blueprint': {
        if (typeof args.programId !== 'string' || !Array.isArray(args.seeds)) {
          throw new Error('derive_pda_blueprint requires "programId" (string) and "seeds" (array).');
        }
        const blueprint = derivePdaBlueprint(args.programId, args.seeds as PdaSeedInput[]);
        return {
          content: [{ type: 'text', text: JSON.stringify(blueprint, null, 2) }],
          structuredContent: blueprint,
        };
      }
      default:
        return {
          isError: true,
          content: [{ type: 'text', text: `Unknown tool: ${name}` }],
        };
    }
  } catch (err) {
    return {
      isError: true,
      content: [{ type: 'text', text: `Tool execution failed: ${(err as Error).message}` }],
    };
  }
}

export function handleJsonRpcMessage(req: JsonRpcRequest): JsonRpcResponse | null {
  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications carry no id and expect no response
  if (req.id === undefined) {
    return null;
  }

  const id = req.id;

  switch (req.method) {
    case 'initialize':
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {
            tools: {},
          },
          serverInfo: SERVER_INFO,
        },
      };
    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };
    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: MCP_TOOLS },
      };
    case 'tools/call': {
      const params = req.params ?? {};
      const toolName = params.name;
      const toolArgs = (params.arguments ?? {}) as Record<string, unknown>;
      if (typeof toolName !== 'string') {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: 'tools/call requires params.name (string)' },
        };
      }
      const outcome = executeMcpTool(toolName, toolArgs);
      return {
        jsonrpc: '2.0',
        id,
        result: outcome,
      };
    }
    default:
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${req.method}` },
      };
  }
}

export function runMcpStdioServer(): void {
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON' },
      };
      process.stdout.write(JSON.stringify(errResp) + '\n');
      return;
    }

    const response = handleJsonRpcMessage(parsed);
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + '\n');
    }
  });
}

// Execute immediately if launched directly as main entrypoint
const thisFile = fileURLToPath(import.meta.url);
if (process.argv[1] && resolve(process.argv[1]) === resolve(thisFile)) {
  runMcpStdioServer();
}
