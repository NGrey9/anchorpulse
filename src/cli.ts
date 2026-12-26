#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { diffAnchorIdls, formatDiffMarkdown } from './core/idl-diff.ts';
import { parseAnchorIdl } from './core/idl-parser.ts';
import { derivePdaBlueprint } from './core/pda-blueprint.ts';
import { diffReportToSarif, securityReportToSarif } from './core/sarif.ts';
import { formatSecurityMarkdown, scanAnchorSecurity } from './core/security-scanner.ts';
import type { NormalizedIdl, PdaSeedInput } from './core/types.ts';
import { runMcpStdioServer } from './mcp-server.ts';
import { startWebServer } from './web-server.ts';

function formatInspectMarkdown(idl: NormalizedIdl): string {
  const lines: string[] = [];
  lines.push(`# AnchorPulse IDL Inspection — \`${idl.name}\``);
  lines.push('');
  lines.push(`- **Version:** \`${idl.version}\` | **Format:** \`${idl.format}\` (spec \`${idl.specVersion}\`)`);
  lines.push(`- **Program Address:** \`${idl.address ?? 'unspecified'}\``);
  lines.push(
    `- **Summary:** ${idl.summary.instructionCount} instructions · ${idl.summary.accountTypeCount} account structs · ${idl.summary.pdaAccountRefs} PDA refs · ${idl.summary.signerAccountRefs} signer refs · ${idl.summary.discriminatorMismatches} discriminator mismatches`,
  );
  lines.push('');
  lines.push('## Instructions');
  lines.push('| Instruction | 8-Byte Discriminator | Accounts | Args |');
  lines.push('| --- | --- | --- | --- |');
  for (const ix of idl.instructions) {
    const accList = ix.accounts
      .map((a) => `${a.name}${a.signer ? ' [SIGNER]' : ''}${a.writable ? ' [MUT]' : ''}${a.pda ? ' [PDA]' : ''}${a.isInit ? ' [INIT]' : ''}`)
      .join(', ');
    const argList = ix.args.map((a) => `${a.name}: ${a.type}`).join(', ') || 'none';
    const discStatus = ix.discriminatorValid ? `\`0x${ix.discriminatorHex}\` (OK)` : `\`0x${ix.discriminatorHex}\` (MISMATCH)`;
    lines.push(
      `| \`${ix.name}\` | ${discStatus} | ${accList} | ${argList} |`,
    );
  }
  if (idl.accounts.length > 0) {
    lines.push('');
    lines.push('## Account Struct Layouts & Rent-Exempt Estimates');
    lines.push('| Account | Discriminator | Estimated Size | Rent-Exempt Minimum | Fields |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const acc of idl.accounts) {
      const sz = acc.estimatedBytes !== null ? `${acc.estimatedBytes} B` : 'dynamic';
      const rent =
        acc.rentExemptLamports !== null && acc.rentExemptSol !== null
          ? `${acc.rentExemptLamports.toLocaleString('en-US')} lamports (${acc.rentExemptSol})`
          : 'dynamic';
      const fieldStr = acc.fields.map((f) => `${f.name}:${f.type}`).join(', ');
      lines.push(
        `| \`${acc.name}\` | \`0x${acc.discriminatorHex}\` (${acc.discriminatorValid ? 'OK' : 'MISMATCH'}) | ${sz} | ${rent} | ${fieldStr} |`,
      );
    }
  }
  return lines.join('\n');
}

function parseSeedFlag(raw: string): PdaSeedInput {
  const sep = raw.indexOf(':');
  if (sep <= 0) {
    throw new Error(`Invalid --seed "${raw}". Expected "<kind>:<value>" (e.g. utf8:vault, pubkey:111..., u64le:1).`);
  }
  const kind = raw.slice(0, sep) as PdaSeedInput['kind'];
  const value = raw.slice(sep + 1);
  return { kind, value };
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

function getAllFlagValues(args: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length - 1; i++) {
    if (args[i] === flag) out.push(args[i + 1]!);
  }
  return out;
}

function printUsage(): void {
  const text = `AnchorPulse v1.1.0 — Local-First Solana Anchor IDL Inspector, Security Scanner & MCP Server

Usage:
  node src/cli.ts inspect <idl.json> [--format json|markdown]
  node src/cli.ts diff <base.idl.json> <target.idl.json> [--format json|markdown|sarif] [--fail-on-breaking]
  node src/cli.ts scan <program.rs> [--idl <idl.json>] [--format json|markdown|sarif] [--fail-on-findings]
  node src/cli.ts pda --program <BASE58> --seed <kind:value> [--seed ...] [--format json|text]
  node src/cli.ts serve [--port 4789] [--host 127.0.0.1]
  node src/cli.ts mcp
`;
  process.stdout.write(text);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  if (cmd === 'mcp') {
    runMcpStdioServer();
    return;
  }

  if (cmd === 'serve') {
    const port = Number(getFlagValue(argv, '--port') ?? '4789');
    const host = getFlagValue(argv, '--host') ?? '127.0.0.1';
    const srv = await startWebServer({ port, host });
    process.stdout.write(`AnchorPulse Local Explorer running at ${srv.url}\n`);
    return;
  }

  if (cmd === 'inspect') {
    const file = argv[1];
    if (!file) throw new Error('Missing <idl.json> path');
    const format = getFlagValue(argv, '--format') ?? 'json';
    const raw = readFileSync(resolve(file), 'utf8');
    const parsed = parseAnchorIdl(raw);
    if (format === 'markdown') {
      process.stdout.write(formatInspectMarkdown(parsed) + '\n');
    } else {
      process.stdout.write(JSON.stringify(parsed, null, 2) + '\n');
    }
    return;
  }

  if (cmd === 'diff') {
    const basePath = argv[1];
    const targetPath = argv[2];
    if (!basePath || !targetPath) throw new Error('Usage: diff <base.idl.json> <target.idl.json>');
    const format = getFlagValue(argv, '--format') ?? 'json';
    const failOnBreaking = argv.includes('--fail-on-breaking');
    const baseRaw = readFileSync(resolve(basePath), 'utf8');
    const targetRaw = readFileSync(resolve(targetPath), 'utf8');
    const report = diffAnchorIdls(baseRaw, targetRaw);

    if (format === 'markdown') {
      process.stdout.write(formatDiffMarkdown(report) + '\n');
    } else if (format === 'sarif') {
      process.stdout.write(JSON.stringify(diffReportToSarif(report, targetPath), null, 2) + '\n');
    } else {
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    }
    if (failOnBreaking && report.hasBreakingChanges) {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === 'scan') {
    const rustPath = argv[1];
    if (!rustPath) throw new Error('Usage: scan <program.rs> [--idl <idl.json>]');
    const idlPath = getFlagValue(argv, '--idl');
    const format = getFlagValue(argv, '--format') ?? 'json';
    const failOnFindings = argv.includes('--fail-on-findings');

    const rustSource = readFileSync(resolve(rustPath), 'utf8');
    const idlRaw = idlPath ? readFileSync(resolve(idlPath), 'utf8') : undefined;
    const report = scanAnchorSecurity({
      rustSource,
      rustFile: rustPath,
      idl: idlRaw,
      idlFile: idlPath,
    });

    if (format === 'markdown') {
      process.stdout.write(formatSecurityMarkdown(report) + '\n');
    } else if (format === 'sarif') {
      process.stdout.write(JSON.stringify(securityReportToSarif(report), null, 2) + '\n');
    } else {
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    }

    if (failOnFindings && !report.passed) {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === 'pda') {
    const programId = getFlagValue(argv, '--program');
    const rawSeeds = getAllFlagValues(argv, '--seed');
    const format = getFlagValue(argv, '--format') ?? 'json';
    if (!programId) throw new Error('Missing --program <BASE58_PROGRAM_ID>');
    if (rawSeeds.length === 0) throw new Error('Provide at least one --seed <kind:value>');
    const seeds = rawSeeds.map(parseSeedFlag);
    const result = derivePdaBlueprint(programId, seeds);
    if (format === 'text') {
      process.stdout.write(
        `PDA Address:    ${result.pdaAddress}\nCanonical Bump: ${result.canonicalBump}\nAttempts:       ${result.attemptsChecked}\n\n${result.anchorConstraintSnippet}\n\n${result.typescriptSnippet}\n`,
      );
    } else {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    }
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
}

main().catch((err) => {
  process.stderr.write(`AnchorPulse error: ${(err as Error).message}\n`);
  process.exit(1);
});
