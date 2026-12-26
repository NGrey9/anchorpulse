// AnchorPulse Browser Engine (Zero External Dependencies, Pure ESM)
// Mirrors src/core/* with synchronous FIPS 180-4 SHA-256 + BigInt Ed25519 curve math.

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i], BigInt(i));
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(chunks) {
  const enc = new TextEncoder();
  const bufs = chunks.map((c) => (typeof c === 'string' ? enc.encode(c) : c));
  const totalLen = bufs.reduce((a, b) => a + b.length, 0);
  const data = new Uint8Array(totalLen);
  let off = 0;
  for (const b of bufs) {
    data.set(b, off);
    off += b.length;
  }

  const bitLen = BigInt(totalLen) * 8n;
  const paddedLen = Math.ceil((totalLen + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[totalLen] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  dv.setUint32(paddedLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  outDv.setUint32(0, h0, false);
  outDv.setUint32(4, h1, false);
  outDv.setUint32(8, h2, false);
  outDv.setUint32(12, h3, false);
  outDv.setUint32(16, h4, false);
  outDv.setUint32(20, h5, false);
  outDv.setUint32(24, h6, false);
  outDv.setUint32(28, h7, false);
  return out;
}

const ED25519_P = (1n << 255n) - 19n;
const modP = (n) => ((n % ED25519_P) + ED25519_P) % ED25519_P;
function modPow(base, exp, modulus = ED25519_P) {
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}
const ED25519_D = modP(-121665n * modPow(121666n, ED25519_P - 2n));
const ED25519_SQRT_M1 = modPow(2n, (ED25519_P - 1n) / 4n);
const ED25519_EXP = (ED25519_P - 5n) / 8n;

export function base58Decode(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base58 string must be non-empty');
  }
  let value = 0n;
  for (const ch of input) {
    const digit = BASE58_MAP.get(ch);
    if (digit === undefined) throw new Error(`Invalid Base58 character "${ch}"`);
    value = value * 58n + digit;
  }
  const bytes = [];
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

export function base58Encode(bytes) {
  let value = 0n;
  for (const b of bytes) value = (value << 8n) + BigInt(b);
  let encoded = '';
  while (value > 0n) {
    encoded = BASE58_ALPHABET[Number(value % 58n)] + encoded;
    value /= 58n;
  }
  let leadingZeros = 0;
  for (const b of bytes) {
    if (b === 0) leadingZeros++;
    else break;
  }
  return '1'.repeat(leadingZeros) + encoded;
}

export function decodePubkey(address) {
  const bytes = base58Decode(String(address).trim());
  if (bytes.length !== 32) {
    throw new Error(`Invalid Solana public key "${address}": expected 32 bytes, got ${bytes.length}`);
  }
  return bytes;
}

export function isValidPubkey(address) {
  try {
    decodePubkey(address);
    return true;
  } catch {
    return false;
  }
}

export function isOnEd25519Curve(bytes) {
  if (bytes.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) + BigInt(bytes[i]);
  y &= (1n << 255n) - 1n;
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
    if (check === modP(-u)) x = (x * ED25519_SQRT_M1) % ED25519_P;
    else return false;
  }
  const x2 = (x * x) % ED25519_P;
  return modP(y2 - x2) === modP(1n + ((ED25519_D * x2) % ED25519_P) * y2);
}

const PDA_MARKER = new TextEncoder().encode('ProgramDerivedAddress');

export function findProgramAddress(seeds, programId) {
  const pid = decodePubkey(programId);
  const skipped = [];
  for (let bump = 255; bump >= 0; bump--) {
    const digest = sha256Bytes([...seeds, new Uint8Array([bump]), pid, PDA_MARKER]);
    if (!isOnEd25519Curve(digest)) {
      return {
        address: base58Encode(digest),
        bump,
        bytes: digest,
        attemptsChecked: 256 - bump,
        onCurveBumpsSkipped: skipped,
      };
    }
    skipped.push(bump);
  }
  throw new Error('Unable to find PDA bump');
}

export function toSnakeCase(input) {
  return String(input)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .toLowerCase();
}

export function anchorDiscriminator(namespace, name) {
  const preimage = namespace === 'global' ? `${namespace}:${toSnakeCase(name)}` : `${namespace}:${name}`;
  return Array.from(sha256Bytes([preimage]).subarray(0, 8));
}

function discriminatorsEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const SOLANA_ACCOUNT_STORAGE_OVERHEAD = 128;
export const SOLANA_LAMPORTS_PER_BYTE_YEAR = 3480;
export const SOLANA_RENT_EXEMPTION_YEARS = 2;
export const SOLANA_LAMPORTS_PER_SOL = 1_000_000_000;

export function estimateRentExemptLamports(dataBytes) {
  if (!Number.isFinite(dataBytes) || dataBytes < 0) {
    throw new Error(`Invalid Solana account data size: ${String(dataBytes)}`);
  }
  return (
    (SOLANA_ACCOUNT_STORAGE_OVERHEAD + Math.ceil(dataBytes)) *
    SOLANA_LAMPORTS_PER_BYTE_YEAR *
    SOLANA_RENT_EXEMPTION_YEARS
  );
}

export function formatLamportsAsSol(lamports) {
  return `${(lamports / SOLANA_LAMPORTS_PER_SOL).toFixed(8)} SOL`;
}

export const SECURITY_RULE_CWE = Object.freeze({
  'AP-SEC-001': 'CWE-862',
  'AP-SEC-002': 'CWE-20',
  'AP-SEC-003': 'CWE-285',
  'AP-SEC-004': 'CWE-665',
  'AP-SEC-005': 'CWE-94',
  'AP-SEC-006': 'CWE-190',
  'AP-SEC-007': 'CWE-672',
  'AP-SEC-008': 'CWE-345',
});

const PRIMITIVE_SIZES = {
  bool: 1, u8: 1, i8: 1, u16: 2, i16: 2, u32: 4, i32: 4, f32: 4,
  u64: 8, i64: 8, f64: 8, u128: 16, i128: 16, u256: 32, i256: 32,
  pubkey: 32, publicKey: 32,
};

function isRecord(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asNumberArray(v) {
  if (!Array.isArray(v)) return null;
  for (const x of v) if (typeof x !== 'number' || !Number.isInteger(x) || x < 0 || x > 255) return null;
  return v.slice();
}

function formatIdlType(raw) {
  if (typeof raw === 'string') return raw === 'publicKey' ? 'pubkey' : raw;
  if (!isRecord(raw)) return 'unknown';
  if ('defined' in raw) {
    const def = raw.defined;
    if (typeof def === 'string') return `defined<${def}>`;
    if (isRecord(def) && typeof def.name === 'string') return `defined<${def.name}>`;
  }
  if ('option' in raw) return `option<${formatIdlType(raw.option)}>`;
  if ('coption' in raw) return `coption<${formatIdlType(raw.coption)}>`;
  if ('vec' in raw) return `vec<${formatIdlType(raw.vec)}>`;
  if ('array' in raw && Array.isArray(raw.array) && raw.array.length === 2) {
    return `[${formatIdlType(raw.array[0])}; ${String(raw.array[1])}]`;
  }
  return JSON.stringify(raw);
}

function estimateFixedTypeSize(raw, typeMap, seen = new Set()) {
  if (typeof raw === 'string') return raw in PRIMITIVE_SIZES ? PRIMITIVE_SIZES[raw] : null;
  if (!isRecord(raw)) return null;
  if ('array' in raw && Array.isArray(raw.array) && raw.array.length === 2) {
    const sz = estimateFixedTypeSize(raw.array[0], typeMap, seen);
    return sz !== null && typeof raw.array[1] === 'number' ? sz * raw.array[1] : null;
  }
  if ('vec' in raw) return null;
  if ('option' in raw) {
    const inner = estimateFixedTypeSize(raw.option, typeMap, seen);
    return inner === null ? null : 1 + inner;
  }
  if ('coption' in raw) {
    const inner = estimateFixedTypeSize(raw.coption, typeMap, seen);
    return inner === null ? null : 4 + inner;
  }
  if ('defined' in raw) {
    const def = raw.defined;
    const tName = typeof def === 'string' ? def : isRecord(def) && typeof def.name === 'string' ? def.name : null;
    if (!tName || seen.has(tName)) return null;
    const target = typeMap.get(tName);
    if (!target) return null;
    const nextSeen = new Set(seen);
    nextSeen.add(tName);
    const tDef = isRecord(target.type) ? target.type : target;
    if (tDef.kind === 'struct' && Array.isArray(tDef.fields)) {
      let total = 0;
      for (const f of tDef.fields) {
        const s = estimateFixedTypeSize(isRecord(f) && 'type' in f ? f.type : f, typeMap, nextSeen);
        if (s === null) return null;
        total += s;
      }
      return total;
    }
  }
  return null;
}

function normalizePdaSeed(raw) {
  if (!isRecord(raw)) return null;
  if (raw.kind === 'const') {
    if (typeof raw.value === 'string') {
      return { kind: 'const', value: Array.from(new TextEncoder().encode(raw.value)), utf8Hint: raw.value };
    }
    const nums = asNumberArray(raw.value);
    if (nums) {
      const printable = nums.length > 0 && nums.every((b) => b >= 0x20 && b <= 0x7e);
      return {
        kind: 'const',
        value: nums,
        utf8Hint: printable ? new TextDecoder().decode(new Uint8Array(nums)) : undefined,
      };
    }
    return { kind: 'const', value: [] };
  }
  if (raw.kind === 'account') {
    return {
      kind: 'account',
      path: typeof raw.path === 'string' ? raw.path : undefined,
      account: typeof raw.account === 'string' ? raw.account : undefined,
    };
  }
  if (raw.kind === 'arg') {
    return { kind: 'arg', path: typeof raw.path === 'string' ? raw.path : undefined };
  }
  return null;
}

function normalizePda(raw) {
  if (!isRecord(raw) || !Array.isArray(raw.seeds)) return undefined;
  return {
    seeds: raw.seeds.map(normalizePdaSeed).filter(Boolean),
    program: raw.program ? normalizePdaSeed(raw.program) || undefined : undefined,
  };
}

function flattenAccounts(rawAccounts, prefix = '', isInitInstruction = false) {
  const out = [];
  for (let i = 0; i < rawAccounts.length; i++) {
    const item = rawAccounts[i];
    if (!isRecord(item)) continue;
    const name = typeof item.name === 'string' ? item.name : 'unnamed_account';
    if (Array.isArray(item.accounts)) {
      out.push(...flattenAccounts(item.accounts, prefix ? `${prefix}.${name}` : name, isInitInstruction));
      continue;
    }
    const writable = Boolean(typeof item.writable === 'boolean' ? item.writable : item.isMut);
    const signer = Boolean(typeof item.signer === 'boolean' ? item.signer : item.isSigner);
    const optional = Boolean(typeof item.optional === 'boolean' ? item.optional : item.isOptional);
    const address = typeof item.address === 'string' ? item.address : undefined;
    const pda = normalizePda(item.pda);
    const isInit =
      item.init === true ||
      (isInitInstruction && writable && !signer && !address && (Boolean(pda) || (prefix === '' && i === 0)));
    out.push({
      name: prefix ? `${prefix}.${name}` : name,
      writable,
      signer,
      optional,
      isInit,
      address,
      pda,
      relations: Array.isArray(item.relations) ? item.relations.filter((x) => typeof x === 'string') : [],
      docs: Array.isArray(item.docs) ? item.docs.filter((x) => typeof x === 'string') : [],
      groupPath: prefix || undefined,
    });
  }
  return out;
}

function normalizeFields(rawFields, typeMap) {
  if (!Array.isArray(rawFields)) return [];
  return rawFields.map((f, idx) => {
    if (isRecord(f) && 'type' in f) {
      return {
        name: typeof f.name === 'string' ? f.name : `field_${idx}`,
        type: formatIdlType(f.type),
        rawType: f.type,
        fixedBytes: estimateFixedTypeSize(f.type, typeMap),
      };
    }
    return {
      name: `tuple_${idx}`,
      type: formatIdlType(f),
      rawType: f,
      fixedBytes: estimateFixedTypeSize(f, typeMap),
    };
  });
}

export function parseAnchorIdl(input) {
  const raw = typeof input === 'string' ? JSON.parse(input) : input;
  if (!isRecord(raw) || !Array.isArray(raw.instructions)) {
    throw new Error('Anchor IDL must be a JSON object with an "instructions" array');
  }
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  let format = 'anchor-legacy';
  if (typeof metadata.spec === 'string' || typeof raw.address === 'string') {
    format = 'anchor-v0.30+';
  } else {
    for (const ix of raw.instructions) {
      if (isRecord(ix) && Array.isArray(ix.discriminator)) {
        format = 'anchor-v0.30+';
        break;
      }
      if (isRecord(ix) && Array.isArray(ix.accounts)) {
        if (ix.accounts.some((a) => isRecord(a) && ('writable' in a || 'signer' in a))) {
          format = 'anchor-v0.30+';
          break;
        }
      }
    }
  }
  const specVersion = typeof metadata.spec === 'string' ? metadata.spec : format === 'anchor-v0.30+' ? '0.1.0' : 'legacy';
  const name = typeof metadata.name === 'string' ? metadata.name : typeof raw.name === 'string' ? raw.name : 'unnamed_program';
  const version = typeof metadata.version === 'string' ? metadata.version : typeof raw.version === 'string' ? raw.version : '0.0.0';
  const address = typeof raw.address === 'string' ? raw.address : typeof metadata.address === 'string' ? metadata.address : null;
  const description = typeof metadata.description === 'string' ? metadata.description : '';
  const diagnostics = [];

  if (!address) {
    diagnostics.push({ code: 'AP-IDL-001', severity: 'LOW', message: 'Program address is missing from IDL root/metadata.' });
  } else if (!isValidPubkey(address)) {
    diagnostics.push({ code: 'AP-IDL-002', severity: 'HIGH', message: `Program address "${address}" is not a valid 32-byte Base58 Solana public key.` });
  }

  const rawTypes = Array.isArray(raw.types) ? raw.types : [];
  const typeMap = new Map();
  for (const t of rawTypes) if (isRecord(t) && typeof t.name === 'string') typeMap.set(t.name, t);

  const types = rawTypes
    .filter((t) => isRecord(t) && typeof t.name === 'string')
    .map((t) => {
      const tb = isRecord(t.type) ? t.type : {};
      const kind = tb.kind === 'struct' || tb.kind === 'enum' || tb.kind === 'alias' ? tb.kind : 'unknown';
      return {
        name: t.name,
        kind,
        fields: kind === 'struct' ? normalizeFields(tb.fields, typeMap) : [],
        variants: kind === 'enum' && Array.isArray(tb.variants)
          ? tb.variants.map((v, i) => (isRecord(v) && typeof v.name === 'string' ? v.name : `Variant${i}`))
          : [],
      };
    });

  let signerAccountRefs = 0;
  let pdaAccountRefs = 0;
  let discriminatorMismatches = 0;

  const instructions = [];
  for (const item of raw.instructions) {
    if (!isRecord(item) || typeof item.name !== 'string') continue;
    const canonicalName = toSnakeCase(item.name);
    const discriminatorPreimage = `global:${canonicalName}`;
    const expectedDiscriminator = anchorDiscriminator('global', canonicalName);
    const declaredDiscriminator = asNumberArray(item.discriminator);
    const activeDiscriminator = declaredDiscriminator ?? expectedDiscriminator;
    const discriminatorValid = declaredDiscriminator === null ? true : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);
    if (!discriminatorValid) {
      discriminatorMismatches++;
      diagnostics.push({
        code: 'AP-IDL-003',
        severity: 'MEDIUM',
        message: `Instruction "${item.name}" declared discriminator [${declaredDiscriminator.join(',')}] differs from canonical SHA-256("global:${canonicalName}") [${expectedDiscriminator.join(',')}].`,
      });
    }
    const isInitIx = /^(init|initialize|create)(_|$)/i.test(canonicalName);
    const accounts = Array.isArray(item.accounts) ? flattenAccounts(item.accounts, '', isInitIx) : [];
    for (const acc of accounts) {
      if (acc.signer) signerAccountRefs++;
      if (acc.pda) pdaAccountRefs++;
      if (acc.address && !isValidPubkey(acc.address)) {
        diagnostics.push({
          code: 'AP-IDL-004',
          severity: 'MEDIUM',
          message: `Instruction "${item.name}" account "${acc.name}" has invalid fixed pubkey "${acc.address}".`,
        });
      }
    }
    instructions.push({
      name: item.name,
      canonicalName,
      discriminatorPreimage,
      declaredDiscriminator,
      expectedDiscriminator,
      discriminatorHex: bytesToHex(activeDiscriminator),
      expectedDiscriminatorHex: bytesToHex(expectedDiscriminator),
      discriminatorValid,
      accounts,
      args: normalizeFields(item.args, typeMap),
      docs: Array.isArray(item.docs) ? item.docs.filter((x) => typeof x === 'string') : [],
    });
  }

  const accounts = [];
  for (const acc of Array.isArray(raw.accounts) ? raw.accounts : []) {
    if (!isRecord(acc) || typeof acc.name !== 'string') continue;
    const discriminatorPreimage = `account:${acc.name}`;
    const expectedDiscriminator = anchorDiscriminator('account', acc.name);
    const declaredDiscriminator = asNumberArray(acc.discriminator);
    const activeDiscriminator = declaredDiscriminator ?? expectedDiscriminator;
    const discriminatorValid = declaredDiscriminator === null ? true : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);
    if (!discriminatorValid) {
      discriminatorMismatches++;
      diagnostics.push({
        code: 'AP-IDL-005',
        severity: 'HIGH',
        message: `Account "${acc.name}" declared discriminator differs from canonical SHA-256("account:${acc.name}").`,
      });
    }
    let rawFields = isRecord(acc.type) && Array.isArray(acc.type.fields) ? acc.type.fields : undefined;
    if (!rawFields) {
      const m = typeMap.get(acc.name);
      if (m && isRecord(m.type) && Array.isArray(m.type.fields)) rawFields = m.type.fields;
    }
    const fields = normalizeFields(rawFields, typeMap);
    const layoutOffsets = [{ name: '[discriminator]', type: '[u8; 8]', offset: 0, bytes: 8 }];
    let hasDynamicFields = false;
    let bodyBytes = 0;
    let cursor = 8;
    for (const f of fields) {
      layoutOffsets.push({ name: f.name, type: f.type, offset: cursor, bytes: f.fixedBytes });
      if (f.fixedBytes === null) {
        hasDynamicFields = true;
        cursor = null;
      } else {
        bodyBytes += f.fixedBytes;
        if (cursor !== null) cursor += f.fixedBytes;
      }
    }
    const estimatedBytes = hasDynamicFields ? null : 8 + bodyBytes;
    const rentExemptLamports = estimatedBytes !== null ? estimateRentExemptLamports(estimatedBytes) : null;
    const rentExemptSol = rentExemptLamports !== null ? formatLamportsAsSol(rentExemptLamports) : null;
    accounts.push({
      name: acc.name,
      discriminatorPreimage,
      declaredDiscriminator,
      expectedDiscriminator,
      discriminatorHex: bytesToHex(activeDiscriminator),
      expectedDiscriminatorHex: bytesToHex(expectedDiscriminator),
      discriminatorValid,
      fields,
      layoutOffsets,
      estimatedBytes,
      rentExemptLamports,
      rentExemptSol,
      hasDynamicFields,
    });
  }

  const errors = (Array.isArray(raw.errors) ? raw.errors : [])
    .filter((e) => isRecord(e) && typeof e.code === 'number' && typeof e.name === 'string')
    .map((e) => ({ code: e.code, name: e.name, msg: typeof e.msg === 'string' ? e.msg : '' }));

  const events = [];
  for (const ev of Array.isArray(raw.events) ? raw.events : []) {
    if (!isRecord(ev) || typeof ev.name !== 'string') continue;
    const expectedDiscriminator = anchorDiscriminator('event', ev.name);
    const declaredDiscriminator = asNumberArray(ev.discriminator);
    const discriminatorValid = declaredDiscriminator === null ? true : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);
    if (!discriminatorValid) discriminatorMismatches++;
    let rawFields = ev.fields;
    if (!Array.isArray(rawFields)) {
      const m = typeMap.get(ev.name);
      if (m && isRecord(m.type) && Array.isArray(m.type.fields)) rawFields = m.type.fields;
    }
    events.push({
      name: ev.name,
      declaredDiscriminator,
      expectedDiscriminator,
      discriminatorValid,
      fields: normalizeFields(rawFields, typeMap),
    });
  }

  return {
    format, specVersion, name, version, address, description,
    instructions, accounts, types, errors, events, diagnostics,
    summary: {
      instructionCount: instructions.length,
      accountTypeCount: accounts.length,
      customTypeCount: types.length,
      errorCount: errors.length,
      eventCount: events.length,
      signerAccountRefs,
      pdaAccountRefs,
      discriminatorMismatches,
    },
  };
}

function serializePda(pda) {
  if (!pda) return 'none';
  return JSON.stringify({
    seeds: pda.seeds.map((s) => ({
      kind: s.kind, value: s.value ?? null, path: s.path ?? null, account: s.account ?? null,
    })),
    program: pda.program ?? null,
  });
}

export function diffAnchorIdls(baseInput, targetInput) {
  const base = isRecord(baseInput) && 'summary' in baseInput ? baseInput : parseAnchorIdl(baseInput);
  const target = isRecord(targetInput) && 'summary' in targetInput ? targetInput : parseAnchorIdl(targetInput);
  const changes = [];

  if (base.address !== target.address) {
    changes.push({
      ruleId: 'AP-DIFF-001', severity: 'BREAKING', category: 'program', path: 'program.address',
      message: `Program address changed from "${base.address ?? 'null'}" to "${target.address ?? 'null'}".`,
      before: base.address, after: target.address,
      remediation: 'Update declare_id!(), Anchor.toml, client SDKs, and PDA derivations before deploying.',
    });
  }

  const baseIxMap = new Map(base.instructions.map((ix) => [ix.canonicalName, ix]));
  const targetIxMap = new Map(target.instructions.map((ix) => [ix.canonicalName, ix]));

  for (const [ixName, baseIx] of baseIxMap) {
    const targetIx = targetIxMap.get(ixName);
    if (!targetIx) {
      changes.push({
        ruleId: 'AP-DIFF-002', severity: 'BREAKING', category: 'instruction', path: `instructions.${ixName}`,
        message: `Instruction "${baseIx.name}" was removed.`,
        before: baseIx.name, after: null,
        remediation: 'Restore the instruction or release a new major program version and migrate downstream callers.',
      });
      continue;
    }

    const baseDisc = baseIx.declaredDiscriminator ?? baseIx.expectedDiscriminator;
    const targetDisc = targetIx.declaredDiscriminator ?? targetIx.expectedDiscriminator;
    if (!discriminatorsEqual(baseDisc, targetDisc)) {
      changes.push({
        ruleId: 'AP-DIFF-003', severity: 'BREAKING', category: 'discriminator', path: `instructions.${ixName}.discriminator`,
        message: `Instruction "${ixName}" 8-byte discriminator changed from [${baseDisc.join(',')}] to [${targetDisc.join(',')}].`,
        before: baseDisc, after: targetDisc,
        remediation: 'All existing transaction builders and CPI callers will fail with InstructionFallbackNotFound unless updated.',
      });
    }

    const maxAccLen = Math.max(baseIx.accounts.length, targetIx.accounts.length);
    const baseAccByName = new Map(baseIx.accounts.map((a, idx) => [a.name, { acc: a, idx }]));
    const targetAccByName = new Map(targetIx.accounts.map((a, idx) => [a.name, { acc: a, idx }]));

    for (const [accName, baseEntry] of baseAccByName) {
      const targetEntry = targetAccByName.get(accName);
      if (!targetEntry) {
        changes.push({
          ruleId: 'AP-DIFF-004', severity: 'BREAKING', category: 'account', path: `instructions.${ixName}.accounts.${accName}`,
          message: `Account "${accName}" (index ${baseEntry.idx}) was removed from instruction "${ixName}".`,
          before: baseEntry.acc, after: null,
          remediation: 'Keep account positions backward-compatible or bump client SDK major version.',
        });
        continue;
      }
      if (baseEntry.idx !== targetEntry.idx) {
        changes.push({
          ruleId: 'AP-DIFF-004', severity: 'BREAKING', category: 'account', path: `instructions.${ixName}.accounts.${accName}`,
          message: `Account "${accName}" in "${ixName}" moved from index ${baseEntry.idx} to ${targetEntry.idx}.`,
          before: baseEntry.idx, after: targetEntry.idx,
          remediation: 'Solana instruction AccountMeta arrays are positional. Reordering accounts breaks raw transactions and CPIs.',
        });
      }
      if (baseEntry.acc.signer !== targetEntry.acc.signer) {
        const dropped = baseEntry.acc.signer && !targetEntry.acc.signer;
        changes.push({
          ruleId: 'AP-DIFF-005', severity: dropped ? 'CRITICAL' : 'BREAKING', category: 'account',
          path: `instructions.${ixName}.accounts.${accName}.signer`,
          message: dropped
            ? `SECURITY REGRESSION: Account "${accName}" in "${ixName}" dropped its signer requirement (true -> false).`
            : `Account "${accName}" in "${ixName}" now requires signer (false -> true).`,
          before: baseEntry.acc.signer, after: targetEntry.acc.signer,
          remediation: dropped
            ? 'Verify whether Signer<\'info> was accidentally removed; missing signer allows unauthorized execution.'
            : 'Update all clients and CPI callers to sign transactions with this account.',
        });
      }
      if (baseEntry.acc.writable !== targetEntry.acc.writable) {
        changes.push({
          ruleId: 'AP-DIFF-006', severity: 'BREAKING', category: 'account',
          path: `instructions.${ixName}.accounts.${accName}.writable`,
          message: `Account "${accName}" in "${ixName}" changed writable flag (${String(baseEntry.acc.writable)} -> ${String(targetEntry.acc.writable)}).`,
          before: baseEntry.acc.writable, after: targetEntry.acc.writable,
          remediation: 'Update AccountMeta.isWritable on all clients; writable mismatches fail Anchor runtime constraint checks.',
        });
      }
      const bPda = serializePda(baseEntry.acc.pda);
      const tPda = serializePda(targetEntry.acc.pda);
      if (bPda !== tPda && (baseEntry.acc.pda || targetEntry.acc.pda)) {
        changes.push({
          ruleId: 'AP-DIFF-009', severity: 'BREAKING', category: 'pda',
          path: `instructions.${ixName}.accounts.${accName}.pda`,
          message: `PDA seed schema changed on account "${accName}" in "${ixName}".`,
          before: baseEntry.acc.pda ?? null, after: targetEntry.acc.pda ?? null,
          remediation: 'Changing PDA seeds derives a different on-chain address and orphans existing accounts unless migrated.',
        });
      }
    }

    for (const [accName, targetEntry] of targetAccByName) {
      if (!baseAccByName.has(accName)) {
        const isOptEnd = targetEntry.acc.optional && targetEntry.idx >= baseIx.accounts.length;
        changes.push({
          ruleId: isOptEnd ? 'AP-DIFF-011' : 'AP-DIFF-004',
          severity: isOptEnd ? 'NON_BREAKING' : 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}`,
          message: isOptEnd
            ? `Optional account "${accName}" appended at index ${targetEntry.idx} in "${ixName}".`
            : `Required account "${accName}" inserted at index ${targetEntry.idx} in "${ixName}" (total accounts ${baseIx.accounts.length} -> ${maxAccLen}).`,
          before: null, after: targetEntry.acc,
          remediation: isOptEnd ? 'No action required for legacy callers.' : 'Update all client instruction builders to supply the new account.',
        });
      }
    }

    if (baseIx.args.length !== targetIx.args.length) {
      changes.push({
        ruleId: 'AP-DIFF-007', severity: 'BREAKING', category: 'arg', path: `instructions.${ixName}.args`,
        message: `Instruction "${ixName}" argument count changed (${baseIx.args.length} -> ${targetIx.args.length}).`,
        before: baseIx.args.map((a) => `${a.name}:${a.type}`),
        after: targetIx.args.map((a) => `${a.name}:${a.type}`),
        remediation: 'Borsh instruction serialization depends on exact argument count and order.',
      });
    } else {
      for (let i = 0; i < baseIx.args.length; i++) {
        const bA = baseIx.args[i];
        const tA = targetIx.args[i];
        if (bA.type !== tA.type) {
          changes.push({
            ruleId: 'AP-DIFF-007', severity: 'BREAKING', category: 'arg', path: `instructions.${ixName}.args.${bA.name}`,
            message: `Argument #${i} ("${bA.name}") in "${ixName}" changed type from "${bA.type}" to "${tA.type}".`,
            before: `${bA.name}: ${bA.type}`, after: `${tA.name}: ${tA.type}`,
            remediation: 'Type changes alter Borsh byte layout and break transaction deserialization.',
          });
        } else if (bA.name !== tA.name) {
          changes.push({
            ruleId: 'AP-DIFF-010', severity: 'WARN', category: 'arg', path: `instructions.${ixName}.args.${bA.name}`,
            message: `Argument #${i} in "${ixName}" renamed from "${bA.name}" to "${tA.name}" (same type "${bA.type}").`,
            before: bA.name, after: tA.name,
            remediation: 'Verify named-argument SDK bindings and generated TypeScript types.',
          });
        }
      }
    }
  }

  for (const [ixName, targetIx] of targetIxMap) {
    if (!baseIxMap.has(ixName)) {
      changes.push({
        ruleId: 'AP-DIFF-011', severity: 'NON_BREAKING', category: 'instruction', path: `instructions.${ixName}`,
        message: `New instruction "${targetIx.name}" added (${targetIx.accounts.length} accounts, ${targetIx.args.length} args).`,
        before: null, after: targetIx.name,
        remediation: 'Regenerate client IDL types if callers need the new instruction.',
      });
    }
  }

  const baseAccDefs = new Map(base.accounts.map((a) => [a.name, a]));
  const targetAccDefs = new Map(target.accounts.map((a) => [a.name, a]));
  for (const [accName, baseAcc] of baseAccDefs) {
    const targetAcc = targetAccDefs.get(accName);
    if (!targetAcc) {
      changes.push({
        ruleId: 'AP-DIFF-008', severity: 'BREAKING', category: 'layout', path: `accounts.${accName}`,
        message: `Account type "${accName}" was removed from IDL.`,
        before: accName, after: null,
        remediation: 'Indexers and clients deserializing existing on-chain accounts will fail.',
      });
      continue;
    }
    const bDisc = baseAcc.declaredDiscriminator ?? baseAcc.expectedDiscriminator;
    const tDisc = targetAcc.declaredDiscriminator ?? targetAcc.expectedDiscriminator;
    if (!discriminatorsEqual(bDisc, tDisc)) {
      changes.push({
        ruleId: 'AP-DIFF-008', severity: 'BREAKING', category: 'discriminator', path: `accounts.${accName}.discriminator`,
        message: `Account "${accName}" discriminator changed from [${bDisc.join(',')}] to [${tDisc.join(',')}].`,
        before: bDisc, after: tDisc,
        remediation: 'Existing on-chain PDAs cannot be deserialized under a new discriminator.',
      });
    }
    const bSig = baseAcc.fields.map((f) => `${f.name}:${f.type}`);
    const tSig = targetAcc.fields.map((f) => `${f.name}:${f.type}`);
    if (JSON.stringify(bSig) !== JSON.stringify(tSig)) {
      changes.push({
        ruleId: 'AP-DIFF-008', severity: 'BREAKING', category: 'layout', path: `accounts.${accName}.fields`,
        message: `Account "${accName}" Borsh struct layout changed (${baseAcc.estimatedBytes ?? 'dynamic'}B -> ${targetAcc.estimatedBytes ?? 'dynamic'}B).`,
        before: bSig, after: tSig,
        remediation: 'Existing on-chain state requires an explicit realloc/migration instruction.',
      });
    }
  }

  for (const [accName] of targetAccDefs) {
    if (!baseAccDefs.has(accName)) {
      changes.push({
        ruleId: 'AP-DIFF-011', severity: 'NON_BREAKING', category: 'layout', path: `accounts.${accName}`,
        message: `New account type "${accName}" added.`,
        before: null, after: accName,
        remediation: 'No migration needed for existing accounts.',
      });
    }
  }

  const baseErrs = new Map(base.errors.map((e) => [e.name, e]));
  const targetErrs = new Map(target.errors.map((e) => [e.name, e]));
  for (const [errName, bErr] of baseErrs) {
    const tErr = targetErrs.get(errName);
    if (!tErr) {
      changes.push({
        ruleId: 'AP-DIFF-010', severity: 'WARN', category: 'error', path: `errors.${errName}`,
        message: `Custom error "${errName}" (code ${bErr.code}) was removed.`,
        before: bErr, after: null,
        remediation: 'Ensure client error parsers handle removed error codes gracefully.',
      });
    } else if (bErr.code !== tErr.code) {
      changes.push({
        ruleId: 'AP-DIFF-010', severity: 'WARN', category: 'error', path: `errors.${errName}.code`,
        message: `Error "${errName}" code shifted from ${bErr.code} to ${tErr.code}.`,
        before: bErr.code, after: tErr.code,
        remediation: 'Always append new variants to the end of #[error_code] enum.',
      });
    }
  }

  const counts = {
    critical: changes.filter((c) => c.severity === 'CRITICAL').length,
    breaking: changes.filter((c) => c.severity === 'BREAKING').length,
    warn: changes.filter((c) => c.severity === 'WARN').length,
    nonBreaking: changes.filter((c) => c.severity === 'NON_BREAKING').length,
    total: changes.length,
  };

  return {
    baseProgram: { name: base.name, version: base.version, format: base.format, address: base.address },
    targetProgram: { name: target.name, version: target.version, format: target.format, address: target.address },
    hasBreakingChanges: counts.critical > 0 || counts.breaking > 0,
    hasSecurityRegressions: counts.critical > 0,
    counts,
    changes,
  };
}

function unwrapParens(expr) {
  const t = String(expr).trim();
  if (t.startsWith('(') && t.endsWith(')')) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === '(') depth++;
      else if (t[i] === ')') depth--;
      if (depth === 0 && i < t.length - 1) {
        wrapsWhole = false;
        break;
      }
    }
    if (wrapsWhole) return t.slice(1, -1).trim();
  }
  return t;
}

function buildCheckedArithmeticFix(rawLine, errEnum) {
  const trimmed = String(rawLine).trim();
  const compoundMatch = trimmed.match(/^(.+?)\s*(\+=|-=|\*=)\s*([^;]+?);$/);
  if (compoundMatch) {
    const lhs = compoundMatch[1].trim();
    const op = compoundMatch[2];
    const rhs = unwrapParens(compoundMatch[3]);
    const fn = op === '+=' ? 'checked_add' : op === '-=' ? 'checked_sub' : 'checked_mul';
    const errVariant = op === '-=' && errEnum === 'VaultError' ? 'InsufficientFunds' : 'MathOverflow';
    return `${lhs} = ${lhs}.${fn}(${rhs}).ok_or(${errEnum}::${errVariant})?;`;
  }
  const binaryMatch = trimmed.match(/^(.+?=\s*)([^;]+?)\s+([+\-*])\s+([^;]+?);$/);
  if (binaryMatch) {
    const prefix = binaryMatch[1];
    const left = binaryMatch[2].trim();
    const op = binaryMatch[3];
    const right = unwrapParens(binaryMatch[4]);
    const fn = op === '+' ? 'checked_add' : op === '-' ? 'checked_sub' : 'checked_mul';
    const errVariant = op === '-' && errEnum === 'VaultError' ? 'InsufficientFunds' : 'MathOverflow';
    return `${prefix}${left}.${fn}(${right}).ok_or(${errEnum}::${errVariant})?;`;
  }
  return `vault.balance = vault.balance.checked_sub(amount).ok_or(${errEnum}::InsufficientFunds)?;`;
}

// --- 8-Rule Security Scanner ---
const PRIVILEGED_NAME_RE = /^(authority|admin|owner|payer|governance|operator|withdrawer|updater|multisig|manager|controller|signer)$|(_authority|_admin|_owner|_signer|_operator)$/i;
const FINANCIAL_IDENT_RE = /\b(amount|balance|lamports|vault|fee|reward|shares|supply|deposit|withdraw|total|debt|collateral|stake|price|payout|minted|burned|principal|interest|treasury)\b/i;
const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 };

function stripRust(line) {
  let out = '';
  let inStr = false;
  let esc = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (!inStr && ch === '/' && line[i + 1] === '/') break;
    if (ch === '"' && !esc) { inStr = !inStr; out += ' '; continue; }
    if (inStr) { esc = ch === '\\' && !esc; out += ' '; continue; }
    esc = false;
    out += ch;
  }
  return out;
}

function findMatchingBrace(lines, startIdx) {
  let depth = 0;
  let opened = false;
  for (let i = startIdx; i < lines.length; i++) {
    for (const ch of stripRust(lines[i])) {
      if (ch === '{') { depth++; opened = true; }
      else if (ch === '}') { depth--; if (opened && depth <= 0) return i; }
    }
  }
  return lines.length - 1;
}

function parseAccountsStructs(source) {
  const lines = source.split(/\r?\n/);
  const structs = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/#\[derive\([^)]*\bAccounts\b[^)]*\)\]/.test(lines[i].trim())) continue;
    const instructionArgs = [];
    let structLineIdx = -1;
    let structName = '';
    for (let j = i + 1; j < Math.min(i + 15, lines.length); j++) {
      const l = lines[j].trim();
      const ixM = l.match(/#\[instruction\(([\s\S]*?)\)\]/);
      if (ixM) {
        for (const p of ixM[1].split(',')) {
          const n = p.split(':')[0]?.trim();
          if (n) instructionArgs.push(n);
        }
      }
      const sm = l.match(/^(?:pub\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (sm) { structLineIdx = j; structName = sm[1]; break; }
    }
    if (structLineIdx < 0) continue;
    const endIdx = findMatchingBrace(lines, structLineIdx);
    const fields = [];
    let attrs = [];
    let checks = [];
    let inAttr = false;
    let attrBuf = '';
    let depth = 0;
    for (let k = structLineIdx + 1; k < endIdx; k++) {
      const raw = lines[k];
      const t = raw.trim();
      if (!t) continue;
      if (inAttr) {
        attrBuf += ' ' + t;
        for (const ch of stripRust(t)) { if (ch === '(') depth++; else if (ch === ')') depth--; }
        if (depth <= 0 && t.includes(']')) { attrs.push(attrBuf); attrBuf = ''; inAttr = false; }
        continue;
      }
      if (t.startsWith('///')) {
        if (/^\/\/\/\s*CHECK\s*:/i.test(t)) checks.push(t.replace(/^\/\/\/\s*CHECK\s*:/i, '').trim());
        continue;
      }
      if (t.startsWith('//')) continue;
      if (t.startsWith('#[account')) {
        attrBuf = t; depth = 0;
        for (const ch of stripRust(t)) { if (ch === '(') depth++; else if (ch === ')') depth--; }
        if (depth <= 0 && t.endsWith(']')) { attrs.push(attrBuf); attrBuf = ''; }
        else inAttr = true;
        continue;
      }
      if (t.startsWith('#[')) continue;
      const fm = t.match(/^(?:pub\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+?)\s*,?\s*$/);
      if (fm) {
        fields.push({
          name: fm[1],
          typeExpr: fm[2].replace(/,\s*$/, '').trim(),
          line: k + 1,
          column: Math.max(1, raw.indexOf(fm[1]) + 1),
          rawLine: t,
          accountAttrs: attrs,
          checkComments: checks,
        });
        attrs = [];
        checks = [];
      }
    }
    structs.push({ name: structName, line: structLineIdx + 1, instructionArgs, fields });
    i = endIdx;
  }
  return structs;
}

function parseProgramFunctions(source) {
  const lines = source.split(/\r?\n/);
  const fns = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    const m = t.match(/^(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(/);
    if (!m) continue;
    let sig = t;
    let braceIdx = i;
    while (braceIdx < lines.length && !stripRust(lines[braceIdx]).includes('{')) {
      braceIdx++;
      if (braceIdx < lines.length) sig += ' ' + lines[braceIdx].trim();
    }
    if (braceIdx >= lines.length) continue;
    const endIdx = findMatchingBrace(lines, braceIdx);
    const ctxM = sig.match(/Context\s*<\s*(?:'[a-zA-Z_]+\s*,\s*)*([A-Za-z_][A-Za-z0-9_]*)/);
    const bodyLines = [];
    for (let k = braceIdx; k <= endIdx; k++) bodyLines.push({ lineNo: k + 1, text: lines[k] });
    fns.push({
      name: m[1], startLine: i + 1, endLine: endIdx + 1, params: sig,
      contextStruct: ctxM ? ctxM[1] : null,
      bodyLines,
      fullBody: bodyLines.map((b) => stripRust(b.text)).join('\n'),
    });
    i = endIdx;
  }
  return fns;
}

export function scanAnchorSecurity(options = {}) {
  const findings = [];
  const crossChecks = [];
  const rustFile = options.rustFile ?? 'programs/vault/src/lib.rs';
  const idlFile = options.idlFile ?? (options.idl ? 'target/idl/vault.json' : null);
  const parsedIdl = options.idl ? (isRecord(options.idl) && 'summary' in options.idl ? options.idl : parseAnchorIdl(options.idl)) : null;
  const rustSource = options.rustSource ?? '';
  const structs = rustSource ? parseAccountsStructs(rustSource) : [];
  const functions = rustSource ? parseProgramFunctions(rustSource) : [];
  const structByName = new Map(structs.map((s) => [s.name, s]));
  const fnByContext = new Map();
  for (const fn of functions) {
    if (fn.contextStruct) {
      const list = fnByContext.get(fn.contextStruct) ?? [];
      list.push(fn);
      fnByContext.set(fn.contextStruct, list);
    }
  }

  const isUnchecked = (te) => /\b(AccountInfo|UncheckedAccount)\b/.test(te);
  const isSigner = (f) => /\bSigner\s*</.test(f.typeExpr) || /\bsigner\b/.test(f.accountAttrs.join(' '));
  const isProgram = (f) => /\bProgram\s*</.test(f.typeExpr) || /\bInterface\s*</.test(f.typeExpr);

  for (const st of structs) {
    const linkedBody = (fnByContext.get(st.name) ?? []).map((f) => f.fullBody).join('\n');
    const privFields = st.fields.filter((f) => PRIVILEGED_NAME_RE.test(f.name));

    for (const field of st.fields) {
      const attrs = field.accountAttrs.join(' ');
      if (PRIVILEGED_NAME_RE.test(field.name) && !isSigner(field) && !isProgram(field) && !/\bseeds\s*=/.test(attrs)) {
        findings.push({
          ruleId: 'AP-SEC-001', title: 'Missing Signer Verification on Privileged Account', severity: 'CRITICAL',
          cwe: 'CWE-862', source: 'rust', file: rustFile, line: field.line, column: field.column,
          symbol: `${st.name}.${field.name}`, snippet: field.rawLine,
          message: `Privileged account "${field.name}" in #[derive(Accounts)] struct "${st.name}" is typed as "${field.typeExpr}" without Signer<'info> or #[account(signer)]. Any caller can spoof this public key.`,
          remediation: 'Replace the account type with Signer<\'info> (or add #[account(signer)]) so Solana runtime enforces cryptographic signature verification.',
          fixExample: `pub ${field.name}: Signer<'info>,`,
        });
      }

      if (isUnchecked(field.typeExpr) && !field.checkComments.some((c) => c.length >= 8)) {
        findings.push({
          ruleId: 'AP-SEC-002', title: 'Unchecked AccountInfo Missing Safety Justification (/// CHECK:)', severity: 'HIGH',
          cwe: SECURITY_RULE_CWE['AP-SEC-002'], source: 'rust', file: rustFile, line: field.line, column: field.column,
          symbol: `${st.name}.${field.name}`, snippet: field.rawLine,
          message: `Unchecked account "${field.name}" (${field.typeExpr}) in "${st.name}" lacks a descriptive "/// CHECK: <reason>" safety comment and type safety.`,
          remediation: 'Prefer strongly typed Account<\'info, T>, Signer<\'info>, SystemAccount<\'info>, or Program<\'info, P>. If AccountInfo is strictly required, add explicit runtime validation plus a descriptive "/// CHECK:" doc comment.',
          fixExample: `/// CHECK: Verified against expected program ID via address constraint\n#[account(address = EXPECTED_ID)]\npub ${field.name}: UncheckedAccount<'info>,`,
        });
      }

      const isTyped = /\bAccount\s*</.test(field.typeExpr) || /\bAccountLoader\s*</.test(field.typeExpr);
      if (isTyped && /\bmut\b/.test(attrs) && !/\binit\b|\binit_if_needed\b/.test(attrs) && privFields.length > 0) {
        const hasRel = /\bhas_one\s*=/.test(attrs) || /\bconstraint\s*=/.test(attrs) || /\baddress\s*=/.test(attrs)
          || (/\bseeds\s*=/.test(attrs) && privFields.some((pf) => new RegExp(`\\b${pf.name}\\.key\\(\\)`).test(attrs)));
        const hasHandler = linkedBody.length > 0 && privFields.some((pf) =>
          new RegExp(`require_keys_eq!\\s*\\([^)]*${field.name}[^)]*${pf.name}`).test(linkedBody) ||
          new RegExp(`require_keys_eq!\\s*\\([^)]*${pf.name}[^)]*${field.name}`).test(linkedBody) ||
          new RegExp(`${field.name}\\.[a-z_]+\\s*==\\s*[^;]*${pf.name}\\.key\\(\\)`).test(linkedBody));
        if (!hasRel && !hasHandler) {
          const authName = privFields[0].name;
          findings.push({
            ruleId: 'AP-SEC-003', title: 'Missing Ownership / Authority Relationship Check (has_one)', severity: 'HIGH',
            cwe: SECURITY_RULE_CWE['AP-SEC-003'], source: 'rust', file: rustFile, line: field.line, column: field.column,
            symbol: `${st.name}.${field.name}`, snippet: `${attrs} ${field.rawLine}`.trim(),
            message: `Mutable state account "${field.name}" in "${st.name}" is modified alongside "${authName}" without has_one = ${authName}, authority-bound PDA seeds, or an explicit ownership constraint.`,
            remediation: `Bind "${field.name}" to "${authName}" using #[account(mut, has_one = ${authName})] (or authority-derived PDA seeds) so an attacker cannot substitute another user's state account.`,
            fixExample: `#[account(mut, has_one = ${authName})]\npub ${field.name}: ${field.typeExpr},`,
          });
        }
      }

      if (/\binit_if_needed\b/.test(attrs) && !/\bis_initialized\b/.test(linkedBody)) {
        const fixedAttrs = attrs.replace(/\binit_if_needed\b/g, 'init');
        findings.push({
          ruleId: 'AP-SEC-004', title: 'Re-Initialization Risk via init_if_needed Without Initialization Guard', severity: 'HIGH',
          cwe: SECURITY_RULE_CWE['AP-SEC-004'], source: 'rust', file: rustFile, line: field.line, column: field.column,
          symbol: `${st.name}.${field.name}`, snippet: `${attrs} ${field.rawLine}`.trim(),
          message: `Account "${field.name}" in "${st.name}" uses #[account(init_if_needed, ...)] without an explicit "is_initialized" check in the handler. Attackers can re-run initialization logic and overwrite authority or state.`,
          remediation: 'Prefer separate #[account(init, ...)] and update instructions. If init_if_needed is strictly required, guard state writes behind a persisted boolean is_initialized flag.',
          fixExample: `${fixedAttrs || '#[account(init, payer = authority, space = 8 + Vault::INIT_SPACE, seeds = [b"vault", authority.key().as_ref()], bump)]'}\npub ${field.name}: ${field.typeExpr},`,
        });
      }

      const bumpM = attrs.match(/\bbump\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)\b(?!\.)/);
      if (bumpM && /\bseeds\s*=/.test(attrs) && (st.instructionArgs.includes(bumpM[1]) || /bump/i.test(bumpM[1]))) {
        findings.push({
          ruleId: 'AP-SEC-008', title: 'Non-Canonical PDA Bump Supplied by Instruction Argument', severity: 'HIGH',
          cwe: SECURITY_RULE_CWE['AP-SEC-008'], source: 'rust', file: rustFile, line: field.line, column: field.column,
          symbol: `${st.name}.${field.name}`, snippet: `${attrs} ${field.rawLine}`.trim(),
          message: `PDA "${field.name}" in "${st.name}" accepts bump = "${bumpM[1]}" directly instead of deriving Anchor's canonical bump or loading a stored canonical bump (e.g., bump = ${field.name}.bump). Non-canonical bumps allow shadow PDAs.`,
          remediation: 'Use canonical #[account(seeds = [...], bump)] on initialization and persist ctx.bumps.<account>, then validate with bump = <account>.bump.',
          fixExample: `#[account(seeds = [b"vault", authority.key().as_ref()], bump = ${field.name}.bump)]\npub ${field.name}: ${field.typeExpr},`,
        });
      }
    }
  }

  for (const fn of functions) {
    const ctxStruct = fn.contextStruct ? structByName.get(fn.contextStruct) : undefined;
    for (const bl of fn.bodyLines) {
      const cleaned = stripRust(bl.text);

      if (/\b(try_from_slice|try_deserialize)\s*\(/.test(cleaned)) {
        if (!/\.owner\s*==/.test(fn.fullBody) && !/require_keys_eq!\s*\([^)]*\.owner/.test(fn.fullBody)) {
          findings.push({
            ruleId: 'AP-SEC-003', title: 'Raw Account Deserialization Without Program Owner Check', severity: 'HIGH',
            cwe: 'CWE-285', source: 'rust', file: rustFile, line: bl.lineNo, column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name, snippet: bl.text.trim(),
            message: `Handler "${fn.name}" manually deserializes account data without verifying account.owner == ctx.program_id.`,
            remediation: 'Use Anchor Account<\'info, T> or assert require_keys_eq!(*account.owner, crate::ID).',
            fixExample: 'require_keys_eq!(*raw_account.owner, ctx.program_id, VaultError::InvalidOwner);',
          });
        }
      }

      if (/\b(invoke|invoke_signed)\s*\(/.test(cleaned)) {
        const uncheckedProgs = (ctxStruct?.fields ?? []).filter((f) =>
          isUnchecked(f.typeExpr) && /program|cpi|token|system|target/i.test(f.name) && !/\baddress\s*=/.test(f.accountAttrs.join(' ')));
        const hasIdCheck =
          /program\.key\(\)\s*==|program_id\s*==|require_keys_eq!\s*\([^)]*program/.test(fn.fullBody) ||
          uncheckedProgs.some((pf) => new RegExp(`require_keys_eq!\\s*\\([^)]*\\b${pf.name}\\b`).test(fn.fullBody));
        const onlyTyped = ctxStruct !== undefined && uncheckedProgs.length === 0 && ctxStruct.fields.some(isProgram);
        if (uncheckedProgs.length > 0 && !hasIdCheck && !onlyTyped) {
          const progField = uncheckedProgs[0];
          findings.push({
            ruleId: 'AP-SEC-005', title: 'Arbitrary CPI Vulnerability (Unchecked Program ID in invoke/invoke_signed)', severity: 'CRITICAL',
            cwe: SECURITY_RULE_CWE['AP-SEC-005'], source: 'rust', file: rustFile, line: bl.lineNo, column: Math.max(1, bl.text.search(/\b(invoke|invoke_signed)\b/) + 1),
            symbol: fn.name, snippet: bl.text.trim(),
            message: `Handler "${fn.name}" executes a raw CPI via invoke/invoke_signed using unchecked account "${progField.name}" (${progField.typeExpr}) without validating its program ID.`,
            remediation: 'Use Anchor Program<\'info, System> / Program<\'info, Token> with CpiContext::new(...), or explicitly assert require_keys_eq!(program.key(), expected_program::ID) before invoking.',
            fixExample: `// In Accounts struct:\npub ${progField.name}: Program<'info, System>,\n// In handler:\nsystem_program::transfer(CpiContext::new(ctx.accounts.${progField.name}.to_account_info(), ...), amount)?;`,
          });
        }
      }

      const tc = cleaned.trim();
      if (tc && !tc.startsWith('#[') && !tc.startsWith('use ') && !tc.startsWith('pub fn ') && !tc.startsWith('fn ') && !tc.startsWith('const ')) {
        const noArrows = tc.replace(/->/g, '  ');
        const hasOp = /(\+=|-=|\*=|(?<![=!<>+\-*/])\s[+\-*]\s(?!=))/.test(noArrows);
        const hasSafe = /\b(checked_add|checked_sub|checked_mul|checked_div|saturating_add|saturating_sub|saturating_mul)\b/.test(noArrows);
        if (hasOp && !hasSafe && FINANCIAL_IDENT_RE.test(noArrows)) {
          const errEnum = /\bVaultError\b/.test(rustSource) ? 'VaultError' : 'ErrorCode';
          findings.push({
            ruleId: 'AP-SEC-006', title: 'Unchecked Arithmetic on Financial / Balance Value', severity: 'HIGH',
            cwe: SECURITY_RULE_CWE['AP-SEC-006'], source: 'rust', file: rustFile, line: bl.lineNo, column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name, snippet: bl.text.trim(),
            message: `Handler "${fn.name}" performs unchecked arithmetic ("${bl.text.trim()}") on a financial/balance expression. In Rust release builds without overflow-checks = true, integers silently wrap.`,
            remediation: 'Replace +, -, *, +=, -=, *= with checked_add / checked_sub / checked_mul returning a custom Anchor error (e.g., MathOverflow / InsufficientFunds) and enable overflow-checks = true in Cargo.toml.',
            fixExample: buildCheckedArithmeticFix(bl.text, errEnum),
          });
        }
      }

      const isZeroDrain = /(lamports\s*\(\s*\)\s*\.borrow_mut\(\)\s*=\s*0|try_borrow_mut_lamports\(\)\?\s*=\s*0|\*\*.*lamports.*=\s*0)/.test(cleaned);
      const isCloseDrain = /close/i.test(fn.name) && /\.sub_lamports\s*\(\s*[^)]*lamports/i.test(cleaned);
      if (isZeroDrain || isCloseDrain) {
        const hasPoison = /CLOSED_ACCOUNT_DISCRIMINATOR|255\s*;\s*8|0xff\s*;\s*8/.test(fn.fullBody);
        const hasZeroAssign = /\.fill\s*\(\s*0\s*\)/.test(fn.fullBody) && /\.assign\s*\(\s*&?\s*system_program::ID/.test(fn.fullBody);
        if (!hasPoison && !hasZeroAssign) {
          findings.push({
            ruleId: 'AP-SEC-007', title: 'Account Revival Risk via Incomplete Manual Account Closure', severity: 'HIGH',
            cwe: SECURITY_RULE_CWE['AP-SEC-007'], source: 'rust', file: rustFile, line: bl.lineNo, column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name, snippet: bl.text.trim(),
            message: `Handler "${fn.name}" manually drains lamports without zeroing account data, writing CLOSED_ACCOUNT_DISCRIMINATOR, and reassigning ownership to system_program::ID. An attacker can refund rent in the same transaction to revive the account.`,
            remediation: 'Use Anchor\'s built-in #[account(mut, has_one = authority, close = authority)] constraint, which safely transfers lamports, zeroes data, writes CLOSED_ACCOUNT_DISCRIMINATOR, and reassigns owner.',
            fixExample: '#[account(mut, has_one = authority, close = authority)]\npub vault: Account<\'info, Vault>,',
          });
        }
      }

      if (/\bPubkey::create_program_address\s*\(/.test(cleaned) && !/\bfind_program_address\s*\(/.test(fn.fullBody)) {
        findings.push({
          ruleId: 'AP-SEC-008', title: 'Non-Canonical PDA Derivation via Pubkey::create_program_address', severity: 'HIGH',
          cwe: SECURITY_RULE_CWE['AP-SEC-008'], source: 'rust', file: rustFile, line: bl.lineNo, column: Math.max(1, bl.text.search(/Pubkey::create_program_address/) + 1),
          symbol: fn.name, snippet: bl.text.trim(),
          message: `Handler "${fn.name}" calls Pubkey::create_program_address directly without verifying the canonical bump via find_program_address or Anchor's bump constraint. Attackers can supply lower bumps (e.g., 254 instead of 255) to forge duplicate shadow PDAs.`,
          remediation: 'Derive the canonical PDA using Pubkey::find_program_address(...) or Anchor\'s #[account(seeds = [...], bump)] constraint.',
          fixExample: 'let (expected_pda, canonical_bump) = Pubkey::find_program_address(&[b"vault", authority.key().as_ref()], ctx.program_id);',
        });
      }
    }
  }

  if (parsedIdl) {
    const idlTarget = idlFile ?? 'target/idl/program.json';
    for (const ix of parsedIdl.instructions) {
      for (const acc of ix.accounts) {
        if (PRIVILEGED_NAME_RE.test(acc.name) && !acc.signer && !acc.pda && !acc.address) {
          const already = findings.some((f) => f.ruleId === 'AP-SEC-001' && f.source === 'rust' && f.symbol.toLowerCase().endsWith(`.${acc.name.toLowerCase()}`));
          if (!already) {
            findings.push({
              ruleId: 'AP-SEC-001', title: 'IDL Declares Privileged Account Without Signer Flag', severity: 'CRITICAL',
              cwe: 'CWE-862', source: 'idl', file: idlTarget, line: 1, column: 1,
              symbol: `${ix.name}.${acc.name}`, snippet: `instruction=${ix.name}, account=${acc.name}, signer=false`,
              message: `IDL instruction "${ix.name}" marks privileged account "${acc.name}" with signer: false.`,
              remediation: `Change "${acc.name}" to Signer<'info> in Rust and regenerate the Anchor IDL.`,
              fixExample: `pub ${acc.name}: Signer<'info>,`,
            });
          } else {
            crossChecks.push({
              check: `IDL-Rust Signer Sync (${ix.name}.${acc.name})`, status: 'FAIL',
              detail: `Both Rust source and IDL confirm "${acc.name}" in "${ix.name}" is missing signer verification.`,
            });
          }
        }
      }
      for (const arg of ix.args) {
        if (/^(custom_)?bump$|_bump$/i.test(arg.name) && arg.type === 'u8') {
          const already = findings.some((f) => f.ruleId === 'AP-SEC-008' && f.source === 'rust' && toSnakeCase(f.symbol.split('.')[0] ?? '') === ix.canonicalName);
          if (!already) {
            findings.push({
              ruleId: 'AP-SEC-008', title: 'IDL Exposes User-Supplied u8 Bump Argument', severity: 'MEDIUM',
              cwe: 'CWE-345', source: 'idl', file: idlTarget, line: 1, column: 1,
              symbol: `${ix.name}.args.${arg.name}`, snippet: `arg ${arg.name}: u8 in instruction ${ix.name}`,
              message: `IDL instruction "${ix.name}" accepts raw u8 bump argument "${arg.name}".`,
              remediation: 'Remove caller-supplied bump args and use Anchor ctx.bumps or stored canonical bump.',
              fixExample: '#[account(seeds = [...], bump)]\npub pda: Account<\'info, State>,',
            });
          }
        }
      }
    }
    if (rustSource) {
      const rustIxNames = new Set(functions.filter((f) => f.contextStruct !== null).map((f) => toSnakeCase(f.name)));
      const idlIxNames = new Set(parsedIdl.instructions.map((ix) => ix.canonicalName));
      const missRust = [...idlIxNames].filter((n) => !rustIxNames.has(n));
      const missIdl = [...rustIxNames].filter((n) => !idlIxNames.has(n));
      crossChecks.push(
        missRust.length === 0 && missIdl.length === 0
          ? { check: 'Instruction Surface Parity (Rust <-> IDL)', status: 'PASS', detail: `All ${idlIxNames.size} instructions match 1:1 between Rust source and Anchor IDL.` }
          : { check: 'Instruction Surface Parity (Rust <-> IDL)', status: 'WARN', detail: `Drift — IDL only: [${missRust.join(', ') || 'none'}]; Rust only: [${missIdl.join(', ') || 'none'}].` },
      );
      crossChecks.push(
        parsedIdl.summary.discriminatorMismatches === 0
          ? { check: 'SHA-256 Anchor Discriminator Integrity', status: 'PASS', detail: 'All declared IDL discriminators match canonical Anchor SHA-256 hashes.' }
          : { check: 'SHA-256 Anchor Discriminator Integrity', status: 'FAIL', detail: `${parsedIdl.summary.discriminatorMismatches} discriminator mismatch(es) found in IDL.` },
      );
    }
  }

  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.line - b.line);
  const counts = {
    critical: findings.filter((f) => f.severity === 'CRITICAL').length,
    high: findings.filter((f) => f.severity === 'HIGH').length,
    medium: findings.filter((f) => f.severity === 'MEDIUM').length,
    low: findings.filter((f) => f.severity === 'LOW').length,
    info: findings.filter((f) => f.severity === 'INFO').length,
    total: findings.length,
  };
  const riskScore = Math.min(100, findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0));
  return {
    targetFile: rustSource ? rustFile : (idlFile ?? 'inline-idl'),
    idlFile, passed: counts.critical === 0 && counts.high === 0,
    riskScore, rulesEvaluated: 8, counts, findings, crossChecks,
  };
}

export function derivePdaBlueprint(programId, seeds) {
  if (!Array.isArray(seeds) || seeds.length === 0) throw new Error('At least one PDA seed is required');
  const enc = new TextEncoder();
  const encoded = seeds.map((s, idx) => {
    const label = (s.label || `seed_${idx}`).trim();
    if (s.kind === 'utf8') {
      const str = String(s.value);
      const bytes = enc.encode(str);
      if (bytes.length > 32) throw new Error(`Seed "${label}" exceeds 32 bytes`);
      return { bytes, label, rustExpr: `b${JSON.stringify(str)}`, tsExpr: `Buffer.from(${JSON.stringify(str)}, "utf8")` };
    }
    if (s.kind === 'pubkey') {
      const addr = String(s.value).trim();
      return { bytes: decodePubkey(addr), label, rustExpr: `${label}.key().as_ref()`, tsExpr: `new PublicKey(${JSON.stringify(addr)}).toBuffer()` };
    }
    if (s.kind === 'hex') {
      const clean = String(s.value).replace(/^0x/i, '').trim();
      if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) throw new Error(`Invalid hex seed "${s.value}"`);
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      return { bytes, label, rustExpr: `&[${Array.from(bytes).join(', ')}]`, tsExpr: `Buffer.from(${JSON.stringify(clean)}, "hex")` };
    }
    if (s.kind === 'u8') {
      const n = Number(s.value);
      if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error(`Invalid u8 value "${s.value}"`);
      return { bytes: new Uint8Array([n]), label, rustExpr: `&[${n}u8]`, tsExpr: `Buffer.from([${n}])` };
    }
    if (s.kind === 'u64le') {
      const big = BigInt(String(s.value));
      if (big < 0n || big > 0xffffffffffffffffn) throw new Error(`Invalid u64le value "${s.value}"`);
      const buf = new Uint8Array(8);
      new DataView(buf.buffer).setBigUint64(0, big, true);
      return { bytes: buf, label, rustExpr: `&${big.toString()}u64.to_le_bytes()`, tsExpr: `(() => { const b = Buffer.alloc(8); b.writeBigUInt64LE(${big.toString()}n); return b; })()` };
    }
    throw new Error(`Unsupported seed kind: ${s.kind}`);
  });

  const derived = findProgramAddress(encoded.map((e) => e.bytes), programId);
  return {
    programId: String(programId).trim(),
    pdaAddress: derived.address,
    canonicalBump: derived.bump,
    attemptsChecked: derived.attemptsChecked,
    onCurveBumpsSkipped: derived.onCurveBumpsSkipped,
    seeds: encoded.map((e, i) => ({
      index: i, kind: seeds[i].kind, label: e.label, byteLength: e.bytes.length,
      hex: bytesToHex(e.bytes), rustExpr: e.rustExpr, tsExpr: e.tsExpr,
    })),
    anchorConstraintSnippet: [
      '#[account(',
      `    seeds = [${encoded.map((e) => e.rustExpr).join(', ')}],`,
      `    bump, // Canonical bump verified on-chain (expected ${derived.bump})`,
      ')]',
    ].join('\n'),
    typescriptSnippet: [
      'import { PublicKey } from "@solana/web3.js";',
      '',
      `const programId = new PublicKey(${JSON.stringify(String(programId).trim())});`,
      'const [pda, bump] = PublicKey.findProgramAddressSync(',
      '  [',
      ...encoded.map((e) => `    ${e.tsExpr},`),
      '  ],',
      '  programId',
      ');',
      `// Expected PDA: ${derived.address} (canonical bump: ${derived.bump})`,
    ].join('\n'),
  };
}

export function generateAutoFixPreview(rustSource, report) {
  const originalLines = String(rustSource || '').split(/\r?\n/);
  const lines = originalLines.slice();
  const insertions = new Map();
  const appliedRules = new Set();
  const patchItems = [];
  const convertedToSignerLines = new Set();
  const errEnum = /\bVaultError\b/.test(rustSource) ? 'VaultError' : 'ErrorCode';

  const queueBefore = (idx, snippet) => {
    const existing = insertions.get(idx) ?? [];
    if (!existing.includes(snippet)) {
      existing.push(snippet);
      insertions.set(idx, existing);
    }
  };

  const getIndent = (line) => line.match(/^(\s*)/)?.[1] ?? '';
  const rustFindings = (report?.findings ?? []).filter((f) => f.source === 'rust' && f.line >= 1 && f.line <= lines.length);

  for (const f of rustFindings) {
    const idx = f.line - 1;
    const curLine = lines[idx] ?? '';
    const indent = getIndent(curLine);

    if (f.ruleId === 'AP-SEC-001') {
      let patched = curLine;
      if (/\b(AccountInfo|UncheckedAccount)\s*<[^>]+>/.test(curLine)) {
        patched = curLine.replace(/\b(AccountInfo|UncheckedAccount)\s*<[^>]+>/, "Signer<'info>");
        lines[idx] = patched;
        convertedToSignerLines.add(idx);
      } else {
        queueBefore(idx, `${indent}#[account(signer)]`);
        patched = `#[account(signer)] ${curLine.trim()}`;
      }
      appliedRules.add(f.ruleId);
      patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: patched.trim() });
    } else if (f.ruleId === 'AP-SEC-002') {
      if (convertedToSignerLines.has(idx) || /\bSigner\s*</.test(lines[idx] ?? '')) {
        appliedRules.add(f.ruleId);
        patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: (lines[idx] ?? '').trim() });
      } else {
        const checkLine = `${indent}/// CHECK: Verified explicitly against expected owner and program constraints`;
        queueBefore(idx, checkLine);
        appliedRules.add(f.ruleId);
        patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: `${checkLine.trim()}\n${curLine.trim()}` });
      }
    } else if (f.ruleId === 'AP-SEC-003') {
      if (/\b(try_from_slice|try_deserialize)\s*\(/.test(curLine)) {
        const guard = `${indent}require_keys_eq!(*account.owner, ctx.program_id);`;
        queueBefore(idx, guard);
        appliedRules.add(f.ruleId);
        patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: `${guard.trim()}\n${curLine.trim()}` });
      } else {
        const authMatch = f.fixExample.match(/has_one\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)/);
        const authName = authMatch ? authMatch[1] : 'authority';
        for (let k = idx - 1; k >= Math.max(0, idx - 8); k--) {
          if (/#\[account\(/.test(lines[k])) {
            if (!/\bhas_one\s*=/.test(lines[k])) {
              const beforeAttr = lines[k];
              lines[k] = lines[k].replace(/\bmut\b/, `mut, has_one = ${authName}`);
              appliedRules.add(f.ruleId);
              patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: beforeAttr.trim(), after: lines[k].trim() });
            }
            break;
          }
          if (/[{};]/.test(lines[k])) break;
        }
      }
    } else if (f.ruleId === 'AP-SEC-004') {
      for (let k = idx; k >= Math.max(0, idx - 12); k--) {
        if (/\binit_if_needed\b/.test(lines[k])) {
          const beforeLine = lines[k];
          lines[k] = lines[k].replace(/\binit_if_needed\b/g, 'init');
          appliedRules.add(f.ruleId);
          patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: beforeLine.trim(), after: lines[k].trim() });
          break;
        }
      }
    } else if (f.ruleId === 'AP-SEC-005') {
      const progMatch = f.message.match(/unchecked account "([a-zA-Z_][a-zA-Z0-9_]*)"/);
      const progName = progMatch ? progMatch[1] : 'target_program';
      const guard = `${indent}require_keys_eq!(ctx.accounts.${progName}.key(), system_program::ID);`;
      queueBefore(idx, guard);
      appliedRules.add(f.ruleId);
      patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: `${guard.trim()}\n${curLine.trim()}` });
    } else if (f.ruleId === 'AP-SEC-006') {
      const fixedExpr = buildCheckedArithmeticFix(curLine, errEnum);
      lines[idx] = `${indent}${fixedExpr}`;
      appliedRules.add(f.ruleId);
      patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: fixedExpr });
    } else if (f.ruleId === 'AP-SEC-007') {
      const targetMatch = curLine.match(/([a-zA-Z_][a-zA-Z0-9_]*)\.(?:try_borrow_mut_lamports|sub_lamports|lamports)/);
      const acctVar = targetMatch ? targetMatch[1] : 'vault_info';
      const guardLines = [
        `${indent}// Anchor-safe closure: zero data and poison discriminator against Account Revival`,
        `${indent}let mut closed_data = ${acctVar}.try_borrow_mut_data()?;`,
        `${indent}closed_data.fill(0);`,
        `${indent}closed_data[..8].copy_from_slice(&anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR);`,
      ].join('\n');
      queueBefore(idx, guardLines);
      appliedRules.add(f.ruleId);
      patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: curLine.trim(), after: `${guardLines.trim()}\n${curLine.trim()}` });
    } else if (f.ruleId === 'AP-SEC-008') {
      if (/\bPubkey::create_program_address\s*\(/.test(curLine)) {
        const beforeLine = curLine;
        lines[idx] = curLine.replace(/\bPubkey::create_program_address\s*\(/, 'Pubkey::find_program_address(');
        appliedRules.add(f.ruleId);
        patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: beforeLine.trim(), after: lines[idx].trim() });
      } else {
        const fieldName = f.symbol.split('.').pop() || 'vault';
        for (let k = idx; k >= Math.max(0, idx - 12); k--) {
          if (/\bbump\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)\b(?!\.)/.test(lines[k])) {
            const beforeLine = lines[k];
            lines[k] = lines[k].replace(/\bbump\s*=\s*[a-zA-Z_][a-zA-Z0-9_]*\b(?!\.)/, `bump = ${fieldName}.bump`);
            appliedRules.add(f.ruleId);
            patchItems.push({ ruleId: f.ruleId, cwe: f.cwe, line: f.line, symbol: f.symbol, before: beforeLine.trim(), after: lines[k].trim() });
            break;
          }
        }
      }
    }
  }

  const rebuilt = [];
  let changedLines = 0;
  for (let i = 0; i < lines.length; i++) {
    const added = insertions.get(i);
    if (added) {
      for (const block of added) {
        for (const bl of block.split('\n')) {
          rebuilt.push(bl);
          changedLines++;
        }
      }
    }
    if (lines[i] !== originalLines[i]) changedLines++;
    rebuilt.push(lines[i]);
  }

  return {
    originalSource: rustSource,
    patchedSource: rebuilt.join('\n'),
    appliedRuleIds: Array.from(appliedRules).sort(),
    changedLines,
    patchItems,
  };
}

export function formatSecurityMarkdown(report) {
  const lines = [];
  lines.push('# AnchorPulse Security Pre-Flight Report');
  lines.push('');
  lines.push(`- **Target:** \`${report.targetFile}\``);
  if (report.idlFile) lines.push(`- **IDL Cross-Check:** \`${report.idlFile}\``);
  lines.push(`- **Gate Status:** ${report.passed ? 'PASS' : 'FAIL (Blocking Findings)'}`);
  lines.push(`- **Risk Score:** ${report.riskScore}/100 (${report.rulesEvaluated} rules evaluated)`);
  lines.push(
    `- **Counts:** ${report.counts.critical} critical · ${report.counts.high} high · ${report.counts.medium} medium · ${report.counts.low} low`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No security findings detected across all 8 AnchorPulse pre-flight rules.');
  } else {
    lines.push('| Severity | Rule | CWE | Location | Symbol | Issue |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(
        `| **${f.severity}** | \`${f.ruleId}\` | \`${f.cwe}\` | \`${f.file}:${f.line}\` | \`${f.symbol}\` | ${f.title} |`,
      );
    }
    lines.push('');
    lines.push('## Detailed Before/After Rust Patches');
    for (const f of report.findings) {
      lines.push(`### ${f.ruleId} (${f.cwe}) — ${f.title} (\`${f.file}:${f.line}\`)`);
      lines.push(f.message);
      lines.push('');
      lines.push('**Vulnerable Rust (Before):**');
      lines.push('```rust');
      lines.push(f.snippet);
      lines.push('```');
      lines.push('');
      lines.push(`**Patched Rust (After) — ${f.remediation}**`);
      lines.push('```rust');
      lines.push(f.fixExample);
      lines.push('```');
      lines.push('');
    }
  }

  if (report.crossChecks.length > 0) {
    lines.push('## Rust <-> IDL Cross-Checks');
    for (const cc of report.crossChecks) {
      lines.push(`- **[${cc.status}] ${cc.check}:** ${cc.detail}`);
    }
  }
  return lines.join('\n');
}

export function formatDiffMarkdown(report) {
  const lines = [];
  lines.push('# AnchorPulse IDL Diff Report');
  lines.push('');
  lines.push(`- **Base:** \`${report.baseProgram.name}\` v\`${report.baseProgram.version}\` (${report.baseProgram.format})`);
  lines.push(`- **Target:** \`${report.targetProgram.name}\` v\`${report.targetProgram.version}\` (${report.targetProgram.format})`);
  lines.push(
    `- **Verdict:** ${report.hasSecurityRegressions ? 'CRITICAL SECURITY REGRESSION' : report.hasBreakingChanges ? 'BREAKING CHANGES DETECTED' : 'BACKWARD COMPATIBLE'}`,
  );
  lines.push(
    `- **Summary:** ${report.counts.critical} critical · ${report.counts.breaking} breaking · ${report.counts.warn} warn · ${report.counts.nonBreaking} non-breaking`,
  );
  lines.push('');

  if (report.changes.length === 0) {
    lines.push('No differences detected between Base and Target IDLs.');
    return lines.join('\n');
  }

  lines.push('| Severity | Rule | Path | Change |');
  lines.push('| --- | --- | --- | --- |');
  for (const c of report.changes) {
    lines.push(`| **${c.severity}** | \`${c.ruleId}\` | \`${c.path}\` | ${c.message} |`);
  }
  lines.push('');
  lines.push('## Remediation Notes');
  for (const c of report.changes) {
    lines.push(`- **\`${c.ruleId}\` (\`${c.path}\`):** ${c.remediation}`);
  }
  return lines.join('\n');
}

export function buildSarifFromSecurity(report) {
  const mapLvl = (s) => (s === 'CRITICAL' || s === 'HIGH' ? 'error' : s === 'MEDIUM' ? 'warning' : 'note');
  const rules = new Map();
  for (const f of report.findings) {
    if (!rules.has(f.ruleId)) {
      rules.set(f.ruleId, {
        id: f.ruleId, name: f.title, shortDescription: { text: f.title },
        fullDescription: { text: f.remediation }, help: { text: `${f.remediation}\n\nRecommended Fix:\n${f.fixExample}` },
        defaultConfiguration: { level: mapLvl(f.severity) },
        properties: { severity: f.severity, tags: ['solana', 'anchor', 'security', f.cwe] },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'AnchorPulse', version: '1.1.0', informationUri: 'https://github.com/NGrey9/anchorpulse', rules: [...rules.values()] } },
      results: report.findings.map((f) => ({
        ruleId: f.ruleId, level: mapLvl(f.severity),
        message: { text: `[${f.severity}] ${f.message} (${f.remediation})` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: Math.max(1, f.line), startColumn: Math.max(1, f.column) } } }],
      })),
    }],
  };
}

export function buildSarifFromDiff(report, uri = 'target/idl/program.json') {
  const mapLvl = (s) => (s === 'CRITICAL' || s === 'BREAKING' ? 'error' : s === 'WARN' ? 'warning' : 'note');
  const rules = new Map();
  for (const c of report.changes) {
    if (!rules.has(c.ruleId)) {
      rules.set(c.ruleId, {
        id: c.ruleId, name: `IDL Diff ${c.category}`, shortDescription: { text: `Anchor IDL ${c.category} compatibility check` },
        fullDescription: { text: c.remediation }, help: { text: c.remediation },
        defaultConfiguration: { level: mapLvl(c.severity) },
        properties: { severity: c.severity, tags: ['solana', 'anchor', 'idl-diff', c.category] },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'AnchorPulse', version: '1.1.0', informationUri: 'https://github.com/NGrey9/anchorpulse', rules: [...rules.values()] } },
      results: report.changes.map((c) => ({
        ruleId: c.ruleId, level: mapLvl(c.severity),
        message: { text: `[${c.severity}] ${c.path}: ${c.message} (${c.remediation})` },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1, startColumn: 1 } } }],
      })),
    }],
  };
}
