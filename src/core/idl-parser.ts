import {
  anchorDiscriminator,
  bytesToHex,
  discriminatorsEqual,
  estimateRentExemptLamports,
  formatLamportsAsSol,
  isValidPubkey,
  toSnakeCase,
} from './crypto-solana.ts';
import type {
  BorshLayoutEntry,
  IdlSpecFormat,
  NormalizedAccountDef,
  NormalizedErrorDef,
  NormalizedEventDef,
  NormalizedField,
  NormalizedIdl,
  NormalizedInstruction,
  NormalizedInstructionAccount,
  NormalizedPda,
  NormalizedPdaSeed,
  NormalizedTypeDef,
  Severity,
} from './types.ts';

type JsonRecord = Record<string, unknown>;

const PRIMITIVE_SIZES: Record<string, number> = {
  bool: 1,
  u8: 1,
  i8: 1,
  u16: 2,
  i16: 2,
  u32: 4,
  i32: 4,
  f32: 4,
  u64: 8,
  i64: 8,
  f64: 8,
  u128: 16,
  i128: 16,
  u256: 32,
  i256: 32,
  pubkey: 32,
  publicKey: 32,
};

function isRecord(v: unknown): v is JsonRecord {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === 'string');
}

function asNumberArray(v: unknown): number[] | null {
  if (!Array.isArray(v)) return null;
  const nums: number[] = [];
  for (const item of v) {
    if (typeof item !== 'number' || !Number.isInteger(item) || item < 0 || item > 255) {
      return null;
    }
    nums.push(item);
  }
  return nums;
}

export function formatIdlType(raw: unknown): string {
  if (typeof raw === 'string') {
    return raw === 'publicKey' ? 'pubkey' : raw;
  }
  if (!isRecord(raw)) {
    return 'unknown';
  }
  if ('defined' in raw) {
    const def = raw.defined;
    if (typeof def === 'string') return `defined<${def}>`;
    if (isRecord(def) && typeof def.name === 'string') return `defined<${def.name}>`;
  }
  if ('option' in raw) {
    return `option<${formatIdlType(raw.option)}>`;
  }
  if ('coption' in raw) {
    return `coption<${formatIdlType(raw.coption)}>`;
  }
  if ('vec' in raw) {
    return `vec<${formatIdlType(raw.vec)}>`;
  }
  if ('array' in raw && Array.isArray(raw.array) && raw.array.length === 2) {
    return `[${formatIdlType(raw.array[0])}; ${String(raw.array[1])}]`;
  }
  return JSON.stringify(raw);
}

export function estimateFixedTypeSize(
  raw: unknown,
  typeMap: Map<string, JsonRecord>,
  seen: Set<string> = new Set(),
): number | null {
  if (typeof raw === 'string') {
    if (raw in PRIMITIVE_SIZES) return PRIMITIVE_SIZES[raw]!;
    if (raw === 'string' || raw === 'bytes') return null;
    return null;
  }
  if (!isRecord(raw)) return null;

  if ('array' in raw && Array.isArray(raw.array) && raw.array.length === 2) {
    const elemSize = estimateFixedTypeSize(raw.array[0], typeMap, seen);
    const len = raw.array[1];
    if (elemSize !== null && typeof len === 'number' && Number.isInteger(len) && len >= 0) {
      return elemSize * len;
    }
    return null;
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
    const typeName =
      typeof def === 'string' ? def : isRecord(def) && typeof def.name === 'string' ? def.name : null;
    if (!typeName || seen.has(typeName)) return null;
    const target = typeMap.get(typeName);
    if (!target) return null;
    const nextSeen = new Set(seen);
    nextSeen.add(typeName);
    const tDef = isRecord(target.type) ? target.type : target;
    if (tDef.kind === 'struct' && Array.isArray(tDef.fields)) {
      let total = 0;
      for (const f of tDef.fields) {
        const fType = isRecord(f) && 'type' in f ? f.type : f;
        const fSize = estimateFixedTypeSize(fType, typeMap, nextSeen);
        if (fSize === null) return null;
        total += fSize;
      }
      return total;
    }
    if (tDef.kind === 'enum' && Array.isArray(tDef.variants)) {
      let maxVariant = 0;
      for (const variant of tDef.variants) {
        if (isRecord(variant) && Array.isArray(variant.fields) && variant.fields.length > 0) {
          let sum = 0;
          for (const vf of variant.fields) {
            const fType = isRecord(vf) && 'type' in vf ? vf.type : vf;
            const sz = estimateFixedTypeSize(fType, typeMap, nextSeen);
            if (sz === null) return null;
            sum += sz;
          }
          if (sum > maxVariant) maxVariant = sum;
        }
      }
      return 1 + maxVariant;
    }
  }
  return null;
}

function tryDecodeUtf8Seed(bytes: number[]): string | undefined {
  if (bytes.length === 0) return undefined;
  const printable = bytes.every((b) => b >= 0x20 && b <= 0x7e);
  if (!printable) return undefined;
  return new TextDecoder().decode(new Uint8Array(bytes));
}

function normalizePdaSeed(raw: unknown): NormalizedPdaSeed | null {
  if (!isRecord(raw)) return null;
  const kind = raw.kind;
  if (kind === 'const') {
    if (typeof raw.value === 'string') {
      const encoded = Array.from(new TextEncoder().encode(raw.value));
      return { kind: 'const', value: encoded, utf8Hint: raw.value };
    }
    const nums = asNumberArray(raw.value);
    if (nums) {
      return { kind: 'const', value: nums, utf8Hint: tryDecodeUtf8Seed(nums) };
    }
    return { kind: 'const', value: [] };
  }
  if (kind === 'account') {
    return {
      kind: 'account',
      path: typeof raw.path === 'string' ? raw.path : undefined,
      account: typeof raw.account === 'string' ? raw.account : undefined,
    };
  }
  if (kind === 'arg') {
    return {
      kind: 'arg',
      path: typeof raw.path === 'string' ? raw.path : undefined,
    };
  }
  return null;
}

function normalizePda(raw: unknown): NormalizedPda | undefined {
  if (!isRecord(raw) || !Array.isArray(raw.seeds)) return undefined;
  const seeds: NormalizedPdaSeed[] = [];
  for (const s of raw.seeds) {
    const parsed = normalizePdaSeed(s);
    if (parsed) seeds.push(parsed);
  }
  const program = raw.program ? normalizePdaSeed(raw.program) ?? undefined : undefined;
  return { seeds, program };
}

function flattenInstructionAccounts(
  rawAccounts: unknown[],
  prefix = '',
  isInitInstruction = false,
): NormalizedInstructionAccount[] {
  const result: NormalizedInstructionAccount[] = [];
  for (let i = 0; i < rawAccounts.length; i++) {
    const item = rawAccounts[i];
    if (!isRecord(item)) continue;
    const name = typeof item.name === 'string' ? item.name : 'unnamed_account';
    if (Array.isArray(item.accounts)) {
      const nextPrefix = prefix ? `${prefix}.${name}` : name;
      result.push(...flattenInstructionAccounts(item.accounts, nextPrefix, isInitInstruction));
      continue;
    }
    const writable = Boolean(
      typeof item.writable === 'boolean'
        ? item.writable
        : typeof item.isMut === 'boolean'
          ? item.isMut
          : false,
    );
    const signer = Boolean(
      typeof item.signer === 'boolean'
        ? item.signer
        : typeof item.isSigner === 'boolean'
          ? item.isSigner
          : false,
    );
    const optional = Boolean(
      typeof item.optional === 'boolean'
        ? item.optional
        : typeof item.isOptional === 'boolean'
          ? item.isOptional
          : false,
    );
    const address = typeof item.address === 'string' ? item.address : undefined;
    const pda = normalizePda(item.pda);
    const relations = asStringArray(item.relations);
    const docs = asStringArray(item.docs);
    const isInit =
      item.init === true ||
      (isInitInstruction && writable && !signer && !address && (Boolean(pda) || (prefix === '' && i === 0)));

    result.push({
      name: prefix ? `${prefix}.${name}` : name,
      writable,
      signer,
      optional,
      isInit,
      address,
      pda,
      relations,
      docs,
      groupPath: prefix || undefined,
    });
  }
  return result;
}

function normalizeFields(rawFields: unknown, typeMap: Map<string, JsonRecord>): NormalizedField[] {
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

export function detectIdlFormat(raw: JsonRecord): IdlSpecFormat {
  const metadata = isRecord(raw.metadata) ? raw.metadata : null;
  if (
    (metadata && typeof metadata.spec === 'string') ||
    typeof raw.address === 'string'
  ) {
    return 'anchor-v0.30+';
  }
  if (Array.isArray(raw.instructions)) {
    for (const ix of raw.instructions) {
      if (isRecord(ix) && Array.isArray(ix.discriminator)) {
        return 'anchor-v0.30+';
      }
      if (isRecord(ix) && Array.isArray(ix.accounts)) {
        for (const acc of ix.accounts) {
          if (isRecord(acc) && ('writable' in acc || 'signer' in acc)) {
            return 'anchor-v0.30+';
          }
          if (isRecord(acc) && ('isMut' in acc || 'isSigner' in acc)) {
            return 'anchor-legacy';
          }
        }
      }
    }
  }
  return 'anchor-legacy';
}

export function parseAnchorIdl(input: string | unknown): NormalizedIdl {
  let raw: unknown = input;
  if (typeof input === 'string') {
    try {
      raw = JSON.parse(input);
    } catch (err) {
      throw new Error(`Invalid Anchor IDL JSON: ${(err as Error).message}`);
    }
  }
  if (!isRecord(raw)) {
    throw new Error('Anchor IDL root must be a JSON object');
  }
  if (!Array.isArray(raw.instructions)) {
    throw new Error('Anchor IDL must contain an "instructions" array');
  }

  const format = detectIdlFormat(raw);
  const metadata = isRecord(raw.metadata) ? raw.metadata : {};
  const specVersion =
    typeof metadata.spec === 'string'
      ? metadata.spec
      : format === 'anchor-v0.30+'
        ? '0.1.0'
        : 'legacy';

  const name =
    typeof metadata.name === 'string'
      ? metadata.name
      : typeof raw.name === 'string'
        ? raw.name
        : 'unnamed_program';
  const version =
    typeof metadata.version === 'string'
      ? metadata.version
      : typeof raw.version === 'string'
        ? raw.version
        : '0.0.0';
  const address =
    typeof raw.address === 'string'
      ? raw.address
      : typeof metadata.address === 'string'
        ? metadata.address
        : null;
  const description = typeof metadata.description === 'string' ? metadata.description : '';

  const diagnostics: Array<{ code: string; severity: Severity; message: string }> = [];

  if (!address) {
    diagnostics.push({
      code: 'AP-IDL-001',
      severity: 'LOW',
      message: 'Program address is missing from IDL root/metadata.',
    });
  } else if (!isValidPubkey(address)) {
    diagnostics.push({
      code: 'AP-IDL-002',
      severity: 'HIGH',
      message: `Program address "${address}" is not a valid 32-byte Base58 Solana public key.`,
    });
  }

  const rawTypes = Array.isArray(raw.types) ? raw.types : [];
  const typeMap = new Map<string, JsonRecord>();
  for (const t of rawTypes) {
    if (isRecord(t) && typeof t.name === 'string') {
      typeMap.set(t.name, t);
    }
  }

  const types: NormalizedTypeDef[] = [];
  for (const t of rawTypes) {
    if (!isRecord(t) || typeof t.name !== 'string') continue;
    const tBody = isRecord(t.type) ? t.type : {};
    const kind =
      tBody.kind === 'struct' || tBody.kind === 'enum' || tBody.kind === 'alias'
        ? tBody.kind
        : 'unknown';
    const fields = kind === 'struct' ? normalizeFields(tBody.fields, typeMap) : [];
    const variants =
      kind === 'enum' && Array.isArray(tBody.variants)
        ? tBody.variants.map((v, i) =>
            isRecord(v) && typeof v.name === 'string' ? v.name : `Variant${i}`,
          )
        : [];
    types.push({ name: t.name, kind, fields, variants });
  }

  const instructions: NormalizedInstruction[] = [];
  let signerAccountRefs = 0;
  let pdaAccountRefs = 0;
  let discriminatorMismatches = 0;

  for (const item of raw.instructions) {
    if (!isRecord(item) || typeof item.name !== 'string') continue;
    const canonicalName = toSnakeCase(item.name);
    const discriminatorPreimage = `global:${canonicalName}`;
    const expectedDiscriminator = anchorDiscriminator('global', canonicalName);
    const declaredDiscriminator = asNumberArray(item.discriminator);
    const activeDiscriminator = declaredDiscriminator ?? expectedDiscriminator;
    const discriminatorValid =
      declaredDiscriminator === null
        ? true
        : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);

    if (!discriminatorValid) {
      discriminatorMismatches++;
      diagnostics.push({
        code: 'AP-IDL-003',
        severity: 'MEDIUM',
        message: `Instruction "${item.name}" declared discriminator [${declaredDiscriminator?.join(',')}] differs from canonical SHA-256("global:${canonicalName}") [${expectedDiscriminator.join(',')}].`,
      });
    }

    const isInitIx = /^(init|initialize|create)(_|$)/i.test(canonicalName);
    const accounts = Array.isArray(item.accounts)
      ? flattenInstructionAccounts(item.accounts, '', isInitIx)
      : [];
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

    const args = normalizeFields(item.args, typeMap);
    const docs = asStringArray(item.docs);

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
      args,
      docs,
    });
  }

  const accounts: NormalizedAccountDef[] = [];
  const rawAccounts = Array.isArray(raw.accounts) ? raw.accounts : [];
  for (const acc of rawAccounts) {
    if (!isRecord(acc) || typeof acc.name !== 'string') continue;
    const discriminatorPreimage = `account:${acc.name}`;
    const expectedDiscriminator = anchorDiscriminator('account', acc.name);
    const declaredDiscriminator = asNumberArray(acc.discriminator);
    const activeDiscriminator = declaredDiscriminator ?? expectedDiscriminator;
    const discriminatorValid =
      declaredDiscriminator === null
        ? true
        : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);
    if (!discriminatorValid) {
      discriminatorMismatches++;
      diagnostics.push({
        code: 'AP-IDL-005',
        severity: 'HIGH',
        message: `Account "${acc.name}" declared discriminator [${declaredDiscriminator?.join(',')}] differs from canonical SHA-256("account:${acc.name}") [${expectedDiscriminator.join(',')}].`,
      });
    }

    // Legacy puts struct inline under acc.type; v0.30+ stores struct in raw.types under same name
    let rawFields: unknown = undefined;
    if (isRecord(acc.type) && Array.isArray(acc.type.fields)) {
      rawFields = acc.type.fields;
    } else {
      const matchedType = typeMap.get(acc.name);
      if (matchedType && isRecord(matchedType.type) && Array.isArray(matchedType.type.fields)) {
        rawFields = matchedType.type.fields;
      }
    }
    const fields = normalizeFields(rawFields, typeMap);
    const layoutOffsets: BorshLayoutEntry[] = [
      { name: '[discriminator]', type: '[u8; 8]', offset: 0, bytes: 8 },
    ];
    let hasDynamicFields = false;
    let bodyBytes = 0;
    let cursor: number | null = 8;
    for (const f of fields) {
      layoutOffsets.push({
        name: f.name,
        type: f.type,
        offset: cursor,
        bytes: f.fixedBytes,
      });
      if (f.fixedBytes === null) {
        hasDynamicFields = true;
        cursor = null;
      } else {
        bodyBytes += f.fixedBytes;
        if (cursor !== null) cursor += f.fixedBytes;
      }
    }
    const estimatedBytes = hasDynamicFields ? null : 8 + bodyBytes;
    const rentExemptLamports =
      estimatedBytes !== null ? estimateRentExemptLamports(estimatedBytes) : null;
    const rentExemptSol =
      rentExemptLamports !== null ? formatLamportsAsSol(rentExemptLamports) : null;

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

  const errors: NormalizedErrorDef[] = [];
  if (Array.isArray(raw.errors)) {
    for (const err of raw.errors) {
      if (!isRecord(err) || typeof err.code !== 'number' || typeof err.name !== 'string') continue;
      errors.push({
        code: err.code,
        name: err.name,
        msg: typeof err.msg === 'string' ? err.msg : '',
      });
    }
  }

  const events: NormalizedEventDef[] = [];
  if (Array.isArray(raw.events)) {
    for (const ev of raw.events) {
      if (!isRecord(ev) || typeof ev.name !== 'string') continue;
      const expectedDiscriminator = anchorDiscriminator('event', ev.name);
      const declaredDiscriminator = asNumberArray(ev.discriminator);
      const discriminatorValid =
        declaredDiscriminator === null
          ? true
          : discriminatorsEqual(declaredDiscriminator, expectedDiscriminator);
      if (!discriminatorValid) {
        discriminatorMismatches++;
        diagnostics.push({
          code: 'AP-IDL-006',
          severity: 'MEDIUM',
          message: `Event "${ev.name}" declared discriminator differs from canonical SHA-256("event:${ev.name}").`,
        });
      }
      let rawFields: unknown = ev.fields;
      if (!Array.isArray(rawFields)) {
        const matched = typeMap.get(ev.name);
        if (matched && isRecord(matched.type) && Array.isArray(matched.type.fields)) {
          rawFields = matched.type.fields;
        }
      }
      events.push({
        name: ev.name,
        declaredDiscriminator,
        expectedDiscriminator,
        discriminatorValid,
        fields: normalizeFields(rawFields, typeMap),
      });
    }
  }

  return {
    format,
    specVersion,
    name,
    version,
    address,
    description,
    instructions,
    accounts,
    types,
    errors,
    events,
    diagnostics,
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
