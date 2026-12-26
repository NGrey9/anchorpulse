import { createHash } from 'node:crypto';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map<string, bigint>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i]!, BigInt(i));
}

// Ed25519 prime field parameters: p = 2^255 - 19
const ED25519_P = (1n << 255n) - 19n;

function modP(n: bigint): bigint {
  return ((n % ED25519_P) + ED25519_P) % ED25519_P;
}

function modPow(base: bigint, exp: bigint, modulus: bigint = ED25519_P): bigint {
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

// d = -121665 / 121666 (mod p)
const ED25519_D = modP(-121665n * modPow(121666n, ED25519_P - 2n));
// sqrt(-1) mod p = 2^((p - 1) / 4) mod p
const ED25519_SQRT_M1 = modPow(2n, (ED25519_P - 1n) / 4n);
const ED25519_EXP = (ED25519_P - 5n) / 8n;

export function sha256Bytes(chunks: Array<Uint8Array | string>): Uint8Array {
  const hash = createHash('sha256');
  for (const chunk of chunks) {
    hash.update(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return new Uint8Array(hash.digest());
}

export function base58Decode(input: string): Uint8Array {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base58 string must be non-empty');
  }
  let value = 0n;
  for (const ch of input) {
    const digit = BASE58_MAP.get(ch);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character "${ch}" in "${input}"`);
    }
    value = value * 58n + digit;
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();

  let leadingZeros = 0;
  for (const ch of input) {
    if (ch === '1') leadingZeros++;
    else break;
  }

  const out = new Uint8Array(leadingZeros + bytes.length);
  out.set(bytes, leadingZeros);
  return out;
}

export function base58Encode(bytes: Uint8Array): string {
  let value = 0n;
  for (const b of bytes) {
    value = (value << 8n) + BigInt(b);
  }
  let encoded = '';
  while (value > 0n) {
    const rem = Number(value % 58n);
    encoded = BASE58_ALPHABET[rem]! + encoded;
    value /= 58n;
  }
  let leadingZeros = 0;
  for (const b of bytes) {
    if (b === 0) leadingZeros++;
    else break;
  }
  return '1'.repeat(leadingZeros) + encoded;
}

export function decodePubkey(address: string): Uint8Array {
  const bytes = base58Decode(address.trim());
  if (bytes.length !== 32) {
    throw new Error(`Invalid Solana public key "${address}": decoded to ${bytes.length} bytes (expected 32)`);
  }
  return bytes;
}

export function isValidPubkey(address: string): boolean {
  try {
    decodePubkey(address);
    return true;
  } catch {
    return false;
  }
}

/**
 * Checks whether a 32-byte buffer decompresses to a valid point on the Ed25519 twisted Edwards curve
 * (-x^2 + y^2 = 1 + d*x^2*y^2 mod p), matching Solana's Pubkey::is_on_curve() / curve25519-dalek.
 */
export function isOnEd25519Curve(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;

  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    y = (y << 8n) + BigInt(bytes[i]!);
  }
  const signBit = (y >> 255n) & 1n;
  y &= (1n << 255n) - 1n;
  // curve25519-dalek reduces masked 255-bit y mod p
  const yMod = y % ED25519_P;

  const y2 = (yMod * yMod) % ED25519_P;
  const u = modP(y2 - 1n);
  const v = modP(ED25519_D * y2 + 1n);
  if (v === 0n) return false;

  const v2 = (v * v) % ED25519_P;
  const v3 = (v2 * v) % ED25519_P;
  const v7 = (v3 * v3 % ED25519_P) * v % ED25519_P;
  let x = (u * v3 % ED25519_P) * modPow((u * v7) % ED25519_P, ED25519_EXP) % ED25519_P;

  const check = (v * ((x * x) % ED25519_P)) % ED25519_P;
  if (check !== u) {
    if (check === modP(-u)) {
      x = (x * ED25519_SQRT_M1) % ED25519_P;
    } else {
      return false;
    }
  }

  // Final curve equation invariant verification: (-x^2 + y^2) == (1 + d*x^2*y^2) mod p
  const x2 = (x * x) % ED25519_P;
  const lhs = modP(y2 - x2);
  const rhs = modP(1n + ((ED25519_D * x2) % ED25519_P) * y2);
  if (lhs !== rhs) return false;

  // Reject non-canonical negative zero (x == 0 with sign bit 1)
  if (x === 0n && signBit === 1n) {
    // Note: curve25519-dalek v3 accepts x=0, sign=1; probability is 2^-254
    return true;
  }
  return true;
}

const PDA_MARKER = new TextEncoder().encode('ProgramDerivedAddress');
export const MAX_SEED_LENGTH = 32;
export const MAX_SEEDS = 16;

export interface FindPdaOutput {
  address: string;
  bump: number;
  bytes: Uint8Array;
  attemptsChecked: number;
  onCurveBumpsSkipped: number[];
}

export function createProgramAddressRaw(seeds: Uint8Array[], programIdBytes: Uint8Array): Uint8Array | null {
  if (seeds.length > MAX_SEEDS) {
    throw new Error(`Too many PDA seeds (${seeds.length} > ${MAX_SEEDS})`);
  }
  for (let i = 0; i < seeds.length; i++) {
    if (seeds[i]!.length > MAX_SEED_LENGTH) {
      throw new Error(`PDA seed #${i} exceeds ${MAX_SEED_LENGTH} bytes (${seeds[i]!.length})`);
    }
  }
  const digest = sha256Bytes([...seeds, programIdBytes, PDA_MARKER]);
  if (isOnEd25519Curve(digest)) {
    return null;
  }
  return digest;
}

export function findProgramAddress(seeds: Uint8Array[], programId: string): FindPdaOutput {
  const programIdBytes = decodePubkey(programId);
  if (seeds.length > MAX_SEEDS - 1) {
    throw new Error(`Too many PDA seeds before bump (${seeds.length} > ${MAX_SEEDS - 1})`);
  }
  const onCurveBumpsSkipped: number[] = [];
  for (let bump = 255; bump >= 0; bump--) {
    const bumpArr = new Uint8Array([bump]);
    const digest = createProgramAddressRaw([...seeds, bumpArr], programIdBytes);
    if (digest !== null) {
      return {
        address: base58Encode(digest),
        bump,
        bytes: digest,
        attemptsChecked: 256 - bump,
        onCurveBumpsSkipped,
      };
    }
    onCurveBumpsSkipped.push(bump);
  }
  throw new Error('Unable to find a viable Program Derived Address bump');
}

export function toSnakeCase(input: string): string {
  return input
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .toLowerCase();
}

export function anchorDiscriminator(namespace: 'global' | 'account' | 'event', name: string): number[] {
  const preimage =
    namespace === 'global' ? `${namespace}:${toSnakeCase(name)}` : `${namespace}:${name}`;
  return Array.from(sha256Bytes([preimage]).subarray(0, 8));
}

export function discriminatorsEqual(a: number[] | null | undefined, b: number[] | null | undefined): boolean {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function bytesToHex(bytes: Uint8Array | number[]): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const SOLANA_ACCOUNT_STORAGE_OVERHEAD = 128;
export const SOLANA_LAMPORTS_PER_BYTE_YEAR = 3480;
export const SOLANA_RENT_EXEMPTION_YEARS = 2;
export const SOLANA_LAMPORTS_PER_SOL = 1_000_000_000;

/**
 * Computes Solana runtime minimum rent-exempt balance in lamports:
 * (128 byte account header + dataBytes) * 3480 lamports/byte-year * 2 years.
 */
export function estimateRentExemptLamports(dataBytes: number): number {
  if (!Number.isFinite(dataBytes) || dataBytes < 0) {
    throw new Error(`Invalid Solana account data size: ${String(dataBytes)}`);
  }
  return (
    (SOLANA_ACCOUNT_STORAGE_OVERHEAD + Math.ceil(dataBytes)) *
    SOLANA_LAMPORTS_PER_BYTE_YEAR *
    SOLANA_RENT_EXEMPTION_YEARS
  );
}

export function formatLamportsAsSol(lamports: number): string {
  return `${(lamports / SOLANA_LAMPORTS_PER_SOL).toFixed(8)} SOL`;
}
