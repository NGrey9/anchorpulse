import {
  bytesToHex,
  decodePubkey,
  findProgramAddress,
  MAX_SEED_LENGTH,
} from './crypto-solana.ts';
import type { PdaBlueprintResult, PdaSeedInput } from './types.ts';

function encodeSeed(seed: PdaSeedInput, index: number): {
  bytes: Uint8Array;
  label: string;
  rustExpr: string;
  tsExpr: string;
} {
  const label = seed.label?.trim() || `seed_${index}`;

  switch (seed.kind) {
    case 'utf8': {
      const str = String(seed.value);
      const bytes = new TextEncoder().encode(str);
      if (bytes.length > MAX_SEED_LENGTH) {
        throw new Error(`UTF-8 seed "${label}" exceeds 32 bytes (${bytes.length})`);
      }
      const escaped = JSON.stringify(str);
      return {
        bytes,
        label,
        rustExpr: `b${escaped}`,
        tsExpr: `Buffer.from(${escaped}, "utf8")`,
      };
    }
    case 'pubkey': {
      const addr = String(seed.value).trim();
      const bytes = decodePubkey(addr);
      return {
        bytes,
        label,
        rustExpr: `${label}.key().as_ref()`,
        tsExpr: `new PublicKey(${JSON.stringify(addr)}).toBuffer()`,
      };
    }
    case 'hex': {
      const clean = String(seed.value).replace(/^0x/i, '').trim();
      if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
        throw new Error(`Invalid hex seed "${String(seed.value)}"`);
      }
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      }
      if (bytes.length > MAX_SEED_LENGTH) {
        throw new Error(`Hex seed "${label}" exceeds 32 bytes (${bytes.length})`);
      }
      return {
        bytes,
        label,
        rustExpr: `&[${Array.from(bytes).join(', ')}]`,
        tsExpr: `Buffer.from(${JSON.stringify(clean)}, "hex")`,
      };
    }
    case 'bytes': {
      if (!Array.isArray(seed.value)) {
        throw new Error(`Seed "${label}" with kind "bytes" requires number[]`);
      }
      const bytes = new Uint8Array(seed.value);
      if (bytes.length > MAX_SEED_LENGTH) {
        throw new Error(`Byte seed "${label}" exceeds 32 bytes (${bytes.length})`);
      }
      return {
        bytes,
        label,
        rustExpr: `&[${Array.from(bytes).join(', ')}]`,
        tsExpr: `Buffer.from([${Array.from(bytes).join(', ')}])`,
      };
    }
    case 'u8': {
      const num = Number(seed.value);
      if (!Number.isInteger(num) || num < 0 || num > 255) {
        throw new Error(`Invalid u8 seed value "${String(seed.value)}"`);
      }
      return {
        bytes: new Uint8Array([num]),
        label,
        rustExpr: `&[${num}u8]`,
        tsExpr: `Buffer.from([${num}])`,
      };
    }
    case 'u16le': {
      const num = Number(seed.value);
      if (!Number.isInteger(num) || num < 0 || num > 0xffff) {
        throw new Error(`Invalid u16le seed value "${String(seed.value)}"`);
      }
      const buf = new Uint8Array(2);
      new DataView(buf.buffer).setUint16(0, num, true);
      return {
        bytes: buf,
        label,
        rustExpr: `&${num}u16.to_le_bytes()`,
        tsExpr: `(() => { const b = Buffer.alloc(2); b.writeUInt16LE(${num}); return b; })()`,
      };
    }
    case 'u32le': {
      const num = Number(seed.value);
      if (!Number.isInteger(num) || num < 0 || num > 0xffffffff) {
        throw new Error(`Invalid u32le seed value "${String(seed.value)}"`);
      }
      const buf = new Uint8Array(4);
      new DataView(buf.buffer).setUint32(0, num, true);
      return {
        bytes: buf,
        label,
        rustExpr: `&${num}u32.to_le_bytes()`,
        tsExpr: `(() => { const b = Buffer.alloc(4); b.writeUInt32LE(${num}); return b; })()`,
      };
    }
    case 'u64le': {
      const big = BigInt(String(seed.value));
      if (big < 0n || big > 0xffffffffffffffffn) {
        throw new Error(`Invalid u64le seed value "${String(seed.value)}"`);
      }
      const buf = new Uint8Array(8);
      new DataView(buf.buffer).setBigUint64(0, big, true);
      return {
        bytes: buf,
        label,
        rustExpr: `&${big.toString()}u64.to_le_bytes()`,
        tsExpr: `(() => { const b = Buffer.alloc(8); b.writeBigUInt64LE(${big.toString()}n); return b; })()`,
      };
    }
    default:
      throw new Error(`Unsupported PDA seed kind: ${String((seed as { kind?: unknown }).kind)}`);
  }
}

export function derivePdaBlueprint(programId: string, seeds: PdaSeedInput[]): PdaBlueprintResult {
  if (!Array.isArray(seeds) || seeds.length === 0) {
    throw new Error('At least one PDA seed is required');
  }
  const encoded = seeds.map((s, idx) => encodeSeed(s, idx));
  const rawBuffers = encoded.map((e) => e.bytes);
  const derived = findProgramAddress(rawBuffers, programId);

  const rustSeedList = encoded.map((e) => e.rustExpr).join(', ');
  const anchorConstraintSnippet = [
    `#[account(`,
    `    seeds = [${rustSeedList}],`,
    `    bump, // Canonical bump verified on-chain (expected ${derived.bump})`,
    `)]`,
  ].join('\n');

  const tsSeedsBlock = encoded.map((e) => `    ${e.tsExpr},`).join('\n');
  const typescriptSnippet = [
    `import { PublicKey } from "@solana/web3.js";`,
    ``,
    `const programId = new PublicKey(${JSON.stringify(programId.trim())});`,
    `const [pda, bump] = PublicKey.findProgramAddressSync(`,
    `  [`,
    tsSeedsBlock,
    `  ],`,
    `  programId`,
    `);`,
    `// Expected PDA: ${derived.address} (canonical bump: ${derived.bump})`,
  ].join('\n');

  return {
    programId: programId.trim(),
    pdaAddress: derived.address,
    canonicalBump: derived.bump,
    attemptsChecked: derived.attemptsChecked,
    onCurveBumpsSkipped: derived.onCurveBumpsSkipped,
    seeds: encoded.map((e, index) => ({
      index,
      kind: seeds[index]!.kind,
      label: e.label,
      byteLength: e.bytes.length,
      hex: bytesToHex(e.bytes),
      rustExpr: e.rustExpr,
      tsExpr: e.tsExpr,
    })),
    anchorConstraintSnippet,
    typescriptSnippet,
  };
}
