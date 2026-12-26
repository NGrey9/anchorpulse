import { toSnakeCase } from './crypto-solana.ts';
import { parseAnchorIdl } from './idl-parser.ts';
import type {
  NormalizedIdl,
  SecurityFinding,
  SecurityScanReport,
  Severity,
} from './types.ts';

interface ParsedAccountField {
  name: string;
  typeExpr: string;
  line: number;
  column: number;
  rawLine: string;
  accountAttrs: string[];
  checkComments: string[];
}

interface ParsedAccountsStruct {
  name: string;
  line: number;
  instructionArgs: string[];
  fields: ParsedAccountField[];
}

interface ParsedFunction {
  name: string;
  startLine: number;
  endLine: number;
  params: string;
  contextStruct: string | null;
  bodyLines: Array<{ lineNo: number; text: string }>;
  fullBody: string;
}

const PRIVILEGED_NAME_RE =
  /^(authority|admin|owner|payer|governance|operator|withdrawer|updater|multisig|manager|controller|signer)$|(_authority|_admin|_owner|_signer|_operator)$/i;

const FINANCIAL_IDENT_RE =
  /\b(amount|balance|lamports|vault|fee|reward|shares|supply|deposit|withdraw|total|debt|collateral|stake|price|payout|minted|burned|principal|interest|treasury)\b/i;

const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3,
  INFO: 0,
};

function stripRustCommentsAndStrings(line: string): string {
  let out = '';
  let inString = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    const next = line[i + 1];
    if (!inString && ch === '/' && next === '/') {
      break;
    }
    if (ch === '"' && !escaped) {
      inString = !inString;
      out += ' ';
      continue;
    }
    if (inString) {
      escaped = ch === '\\' && !escaped;
      out += ' ';
      continue;
    }
    escaped = false;
    out += ch;
  }
  return out;
}

function findMatchingBrace(lines: string[], startLineIdx: number): number {
  let depth = 0;
  let opened = false;
  for (let i = startLineIdx; i < lines.length; i++) {
    const cleaned = stripRustCommentsAndStrings(lines[i]!);
    for (const ch of cleaned) {
      if (ch === '{') {
        depth++;
        opened = true;
      } else if (ch === '}') {
        depth--;
        if (opened && depth <= 0) {
          return i;
        }
      }
    }
  }
  return lines.length - 1;
}

function parseAccountsStructs(source: string): ParsedAccountsStruct[] {
  const lines = source.split(/\r?\n/);
  const structs: ParsedAccountsStruct[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!/#\[derive\([^)]*\bAccounts\b[^)]*\)\]/.test(trimmed)) continue;

    // Look ahead for optional #[instruction(...)] and pub struct Name
    const instructionArgs: string[] = [];
    let structLineIdx = -1;
    let structName = '';

    for (let j = i + 1; j < Math.min(i + 15, lines.length); j++) {
      const l = lines[j]!.trim();
      const ixMatch = l.match(/#\[instruction\(([\s\S]*?)\)\]/);
      if (ixMatch) {
        const argParts = ixMatch[1]!.split(',');
        for (const p of argParts) {
          const argName = p.split(':')[0]?.trim();
          if (argName) instructionArgs.push(argName);
        }
      }
      const sm = l.match(/^(?:pub\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (sm) {
        structLineIdx = j;
        structName = sm[1]!;
        break;
      }
    }
    if (structLineIdx < 0) continue;

    const endIdx = findMatchingBrace(lines, structLineIdx);
    const fields: ParsedAccountField[] = [];

    let pendingAccountAttrs: string[] = [];
    let pendingCheckComments: string[] = [];
    let inMultiLineAttr = false;
    let attrBuffer = '';
    let attrParenDepth = 0;

    for (let k = structLineIdx + 1; k < endIdx; k++) {
      const raw = lines[k]!;
      const t = raw.trim();

      if (t.length === 0) {
        continue;
      }

      if (inMultiLineAttr) {
        attrBuffer += ' ' + t;
        for (const ch of stripRustCommentsAndStrings(t)) {
          if (ch === '(') attrParenDepth++;
          else if (ch === ')') attrParenDepth--;
        }
        if (attrParenDepth <= 0 && t.includes(']')) {
          pendingAccountAttrs.push(attrBuffer);
          attrBuffer = '';
          inMultiLineAttr = false;
        }
        continue;
      }

      if (t.startsWith('///')) {
        if (/^\/\/\/\s*CHECK\s*:/i.test(t)) {
          const reason = t.replace(/^\/\/\/\s*CHECK\s*:/i, '').trim();
          pendingCheckComments.push(reason);
        }
        continue;
      }
      if (t.startsWith('//')) {
        continue;
      }

      if (t.startsWith('#[account')) {
        attrBuffer = t;
        attrParenDepth = 0;
        for (const ch of stripRustCommentsAndStrings(t)) {
          if (ch === '(') attrParenDepth++;
          else if (ch === ')') attrParenDepth--;
        }
        if (attrParenDepth <= 0 && t.endsWith(']')) {
          pendingAccountAttrs.push(attrBuffer);
          attrBuffer = '';
        } else {
          inMultiLineAttr = true;
        }
        continue;
      }

      if (t.startsWith('#[')) {
        continue;
      }

      const fieldMatch = t.match(/^(?:pub\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+?)\s*,?\s*$/);
      if (fieldMatch) {
        const col = raw.indexOf(fieldMatch[1]!) + 1;
        fields.push({
          name: fieldMatch[1]!,
          typeExpr: fieldMatch[2]!.replace(/,\s*$/, '').trim(),
          line: k + 1,
          column: Math.max(1, col),
          rawLine: raw.trim(),
          accountAttrs: pendingAccountAttrs,
          checkComments: pendingCheckComments,
        });
        pendingAccountAttrs = [];
        pendingCheckComments = [];
      }
    }

    structs.push({
      name: structName,
      line: structLineIdx + 1,
      instructionArgs,
      fields,
    });
    i = endIdx;
  }

  return structs;
}

function parseProgramFunctions(source: string): ParsedFunction[] {
  const lines = source.split(/\r?\n/);
  const fns: ParsedFunction[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    const fnMatch = trimmed.match(/^(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(/);
    if (!fnMatch) continue;
    const fnName = fnMatch[1]!;

    // Collect signature lines until '{'
    let sigLines = trimmed;
    let braceLineIdx = i;
    while (braceLineIdx < lines.length && !stripRustCommentsAndStrings(lines[braceLineIdx]!).includes('{')) {
      braceLineIdx++;
      if (braceLineIdx < lines.length) {
        sigLines += ' ' + lines[braceLineIdx]!.trim();
      }
    }
    if (braceLineIdx >= lines.length) continue;

    const endIdx = findMatchingBrace(lines, braceLineIdx);
    const ctxMatch = sigLines.match(/Context\s*<\s*(?:'[a-zA-Z_]+\s*,\s*)*([A-Za-z_][A-Za-z0-9_]*)/);
    const bodyLines: Array<{ lineNo: number; text: string }> = [];
    for (let k = braceLineIdx; k <= endIdx; k++) {
      bodyLines.push({ lineNo: k + 1, text: lines[k]! });
    }
    fns.push({
      name: fnName,
      startLine: i + 1,
      endLine: endIdx + 1,
      params: sigLines,
      contextStruct: ctxMatch ? ctxMatch[1]! : null,
      bodyLines,
      fullBody: bodyLines.map((b) => stripRustCommentsAndStrings(b.text)).join('\n'),
    });
    i = endIdx;
  }
  return fns;
}

function attrText(field: ParsedAccountField): string {
  return field.accountAttrs.join(' ');
}

function isUncheckedType(typeExpr: string): boolean {
  return /\b(AccountInfo|UncheckedAccount)\b/.test(typeExpr);
}

function isSignerField(field: ParsedAccountField): boolean {
  return (
    /\bSigner\s*</.test(field.typeExpr) ||
    /\bsigner\b/.test(attrText(field))
  );
}

function isProgramTyped(field: ParsedAccountField): boolean {
  return (
    /\bProgram\s*</.test(field.typeExpr) ||
    /\bInterface\s*</.test(field.typeExpr)
  );
}

export interface ScanOptions {
  rustSource?: string;
  rustFile?: string;
  idl?: NormalizedIdl | string | unknown;
  idlFile?: string;
}

export function scanAnchorSecurity(options: ScanOptions): SecurityScanReport {
  const findings: SecurityFinding[] = [];
  const crossChecks: SecurityScanReport['crossChecks'] = [];
  const rustFile = options.rustFile ?? 'programs/vault/src/lib.rs';
  const idlFile = options.idlFile ?? (options.idl ? 'target/idl/vault.json' : null);

  let parsedIdl: NormalizedIdl | null = null;
  if (options.idl !== undefined && options.idl !== null && options.idl !== '') {
    parsedIdl =
      typeof options.idl === 'object' && 'summary' in (options.idl as Record<string, unknown>)
        ? (options.idl as NormalizedIdl)
        : parseAnchorIdl(options.idl);
  }

  const rustSource = options.rustSource ?? '';
  const structs = rustSource ? parseAccountsStructs(rustSource) : [];
  const functions = rustSource ? parseProgramFunctions(rustSource) : [];
  const structByName = new Map(structs.map((s) => [s.name, s]));
  const fnByContext = new Map<string, ParsedFunction[]>();
  for (const fn of functions) {
    if (fn.contextStruct) {
      const list = fnByContext.get(fn.contextStruct) ?? [];
      list.push(fn);
      fnByContext.set(fn.contextStruct, list);
    }
  }

  // ---- RUST STRUCT-LEVEL RULES (AP-SEC-001, 002, 003, 004, 007b, 008b) ----
  for (const st of structs) {
    const linkedFns = fnByContext.get(st.name) ?? [];
    const linkedBody = linkedFns.map((f) => f.fullBody).join('\n');

    const privilegedFields = st.fields.filter((f) => PRIVILEGED_NAME_RE.test(f.name));

    for (const field of st.fields) {
      const attrs = attrText(field);

      // AP-SEC-001: Missing Signer<'info> on privileged account
      if (
        PRIVILEGED_NAME_RE.test(field.name) &&
        !isSignerField(field) &&
        !isProgramTyped(field) &&
        !/\bseeds\s*=/.test(attrs)
      ) {
        findings.push({
          ruleId: 'AP-SEC-001',
          title: 'Missing Signer Verification on Privileged Account',
          severity: 'CRITICAL',
          cwe: 'CWE-862',
          source: 'rust',
          file: rustFile,
          line: field.line,
          column: field.column,
          symbol: `${st.name}.${field.name}`,
          snippet: field.rawLine,
          message: `Privileged account "${field.name}" in #[derive(Accounts)] struct "${st.name}" is typed as "${field.typeExpr}" without Signer<'info> or #[account(signer)]. Any caller can spoof this public key.`,
          remediation:
            'Replace the account type with Signer<\'info> (or add #[account(signer)]) so Solana runtime enforces cryptographic signature verification.',
          fixExample: `pub ${field.name}: Signer<'info>,`,
        });
      }

      // AP-SEC-002: AccountInfo / UncheckedAccount missing /// CHECK: safety comment
      if (isUncheckedType(field.typeExpr)) {
        const hasValidCheck = field.checkComments.some((c) => c.length >= 8);
        if (!hasValidCheck) {
          findings.push({
            ruleId: 'AP-SEC-002',
            title: 'Unchecked AccountInfo Missing Safety Justification (/// CHECK:)',
            severity: 'HIGH',
            cwe: 'CWE-20',
            source: 'rust',
            file: rustFile,
            line: field.line,
            column: field.column,
            symbol: `${st.name}.${field.name}`,
            snippet: field.rawLine,
            message: `Unchecked account "${field.name}" (${field.typeExpr}) in "${st.name}" lacks a descriptive "/// CHECK: <reason>" safety comment and type safety.`,
            remediation:
              'Prefer strongly typed Account<\'info, T>, Signer<\'info>, SystemAccount<\'info>, or Program<\'info, P>. If AccountInfo is strictly required, add explicit runtime validation plus a descriptive "/// CHECK:" doc comment.',
            fixExample: `/// CHECK: Verified against expected program ID via address constraint\n#[account(address = EXPECTED_ID)]\npub ${field.name}: UncheckedAccount<'info>,`,
          });
        }
      }

      // AP-SEC-003 (Struct): Mutable Account<'info, T> missing has_one / owner / authority constraint
      const isTypedStateAccount =
        /\bAccount\s*</.test(field.typeExpr) || /\bAccountLoader\s*</.test(field.typeExpr);
      const isMutable = /\bmut\b/.test(attrs);
      const isInitializing = /\binit\b|\binit_if_needed\b/.test(attrs);

      if (isTypedStateAccount && isMutable && !isInitializing && privilegedFields.length > 0) {
        const hasRelationshipCheck =
          /\bhas_one\s*=/.test(attrs) ||
          /\bconstraint\s*=/.test(attrs) ||
          /\baddress\s*=/.test(attrs) ||
          (/\bseeds\s*=/.test(attrs) &&
            privilegedFields.some((pf) => new RegExp(`\\b${pf.name}\\.key\\(\\)`).test(attrs)));

        // Also allow explicit require_keys_eq! / require! authority binding inside the linked handler
        const hasHandlerBinding =
          linkedBody.length > 0 &&
          privilegedFields.some(
            (pf) =>
              new RegExp(`require_keys_eq!\\s*\\([^)]*${field.name}[^)]*${pf.name}`).test(
                linkedBody,
              ) ||
              new RegExp(`require_keys_eq!\\s*\\([^)]*${pf.name}[^)]*${field.name}`).test(
                linkedBody,
              ) ||
              new RegExp(`${field.name}\\.[a-z_]+\\s*==\\s*[^;]*${pf.name}\\.key\\(\\)`).test(
                linkedBody,
              ),
          );

        if (!hasRelationshipCheck && !hasHandlerBinding) {
          const authName = privilegedFields[0]!.name;
          findings.push({
            ruleId: 'AP-SEC-003',
            title: 'Missing Ownership / Authority Relationship Check (has_one)',
            severity: 'HIGH',
            cwe: 'CWE-285',
            source: 'rust',
            file: rustFile,
            line: field.line,
            column: field.column,
            symbol: `${st.name}.${field.name}`,
            snippet: `${attrs} ${field.rawLine}`.trim(),
            message: `Mutable state account "${field.name}" in "${st.name}" is modified alongside "${authName}" without has_one = ${authName}, authority-bound PDA seeds, or an explicit ownership constraint.`,
            remediation: `Bind "${field.name}" to "${authName}" using #[account(mut, has_one = ${authName})] (or authority-derived PDA seeds) so an attacker cannot substitute another user's state account.`,
            fixExample: `#[account(mut, has_one = ${authName})]\npub ${field.name}: ${field.typeExpr},`,
          });
        }
      }

      // AP-SEC-004: init_if_needed re-initialization / account-squatting risk
      if (/\binit_if_needed\b/.test(attrs)) {
        const hasInitGuard = /\bis_initialized\b/.test(linkedBody);
        if (!hasInitGuard) {
          findings.push({
            ruleId: 'AP-SEC-004',
            title: 'Re-Initialization Risk via init_if_needed Without Initialization Guard',
            severity: 'HIGH',
            cwe: 'CWE-665',
            source: 'rust',
            file: rustFile,
            line: field.line,
            column: field.column,
            symbol: `${st.name}.${field.name}`,
            snippet: `${attrs} ${field.rawLine}`.trim(),
            message: `Account "${field.name}" in "${st.name}" uses #[account(init_if_needed, ...)] without an explicit "is_initialized" check in the handler. Attackers can re-run initialization logic and overwrite authority or state.`,
            remediation:
              'Prefer separate #[account(init, ...)] and update instructions. If init_if_needed is strictly required, guard state writes behind a persisted boolean is_initialized flag.',
            fixExample: `#[account(init, payer = authority, space = 8 + Vault::INIT_SPACE, seeds = [b"vault", authority.key().as_ref()], bump)]\npub ${field.name}: ${field.typeExpr},`,
          });
        }
      }

      // AP-SEC-008 (Struct): User-supplied instruction arg used directly as PDA bump
      const bumpArgMatch = attrs.match(/\bbump\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)\b(?!\.)/);
      if (bumpArgMatch && /\bseeds\s*=/.test(attrs)) {
        const bumpIdent = bumpArgMatch[1]!;
        if (st.instructionArgs.includes(bumpIdent) || /bump/i.test(bumpIdent)) {
          findings.push({
            ruleId: 'AP-SEC-008',
            title: 'Non-Canonical PDA Bump Supplied by Instruction Argument',
            severity: 'HIGH',
            cwe: 'CWE-345',
            source: 'rust',
            file: rustFile,
            line: field.line,
            column: field.column,
            symbol: `${st.name}.${field.name}`,
            snippet: `${attrs} ${field.rawLine}`.trim(),
            message: `PDA "${field.name}" in "${st.name}" accepts bump = "${bumpIdent}" directly instead of deriving Anchor's canonical bump or loading a stored canonical bump (e.g., bump = ${field.name}.bump). Non-canonical bumps allow shadow PDAs.`,
            remediation:
              'Use canonical #[account(seeds = [...], bump)] on initialization and persist ctx.bumps.<account>, then validate with bump = <account>.bump.',
            fixExample: `#[account(seeds = [b"vault", authority.key().as_ref()], bump = ${field.name}.bump)]\npub ${field.name}: ${field.typeExpr},`,
          });
        }
      }
    }
  }

  // ---- RUST HANDLER-LEVEL RULES (AP-SEC-003b, 005, 006, 007, 008a) ----
  for (const fn of functions) {
    const ctxStruct = fn.contextStruct ? structByName.get(fn.contextStruct) : undefined;

    // AP-SEC-003b: Raw AccountInfo deserialization without owner check
    for (const bl of fn.bodyLines) {
      const cleaned = stripRustCommentsAndStrings(bl.text);
      if (/\b(try_from_slice|try_deserialize)\s*\(/.test(cleaned)) {
        const hasOwnerCheck =
          /\.owner\s*==/.test(fn.fullBody) || /require_keys_eq!\s*\([^)]*\.owner/.test(fn.fullBody);
        if (!hasOwnerCheck) {
          findings.push({
            ruleId: 'AP-SEC-003',
            title: 'Raw Account Deserialization Without Program Owner Check',
            severity: 'HIGH',
            cwe: 'CWE-285',
            source: 'rust',
            file: rustFile,
            line: bl.lineNo,
            column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name,
            snippet: bl.text.trim(),
            message: `Handler "${fn.name}" manually deserializes account data without verifying account.owner == ctx.program_id.`,
            remediation:
              'Use Anchor Account<\'info, T> (which enforces owner + discriminator checks automatically) or assert require_keys_eq!(*account.owner, crate::ID).',
            fixExample: `require_keys_eq!(*raw_account.owner, ctx.program_id, VaultError::InvalidOwner);`,
          });
        }
      }

      // AP-SEC-005: Unchecked CPI (invoke / invoke_signed) without program_id verification
      if (/\b(invoke|invoke_signed)\s*\(/.test(cleaned)) {
        // Check if context struct has untyped program AccountInfo/UncheckedAccount and no program_id check in handler
        const uncheckedProgramFields = (ctxStruct?.fields ?? []).filter(
          (f) =>
            isUncheckedType(f.typeExpr) &&
            /program|cpi|token|system|target/i.test(f.name) &&
            !/\baddress\s*=/.test(attrText(f)),
        );
        const hasExplicitProgramIdCheck =
          /program\.key\(\)\s*==|program_id\s*==|require_keys_eq!\s*\([^)]*program/.test(
            fn.fullBody,
          );
        const usesOnlyTypedPrograms =
          ctxStruct !== undefined &&
          uncheckedProgramFields.length === 0 &&
          ctxStruct.fields.some((f) => isProgramTyped(f));

        if (uncheckedProgramFields.length > 0 && !hasExplicitProgramIdCheck && !usesOnlyTypedPrograms) {
          const progField = uncheckedProgramFields[0]!;
          findings.push({
            ruleId: 'AP-SEC-005',
            title: 'Arbitrary CPI Vulnerability (Unchecked Program ID in invoke/invoke_signed)',
            severity: 'CRITICAL',
            cwe: 'CWE-94',
            source: 'rust',
            file: rustFile,
            line: bl.lineNo,
            column: Math.max(1, bl.text.search(/\b(invoke|invoke_signed)\b/) + 1),
            symbol: fn.name,
            snippet: bl.text.trim(),
            message: `Handler "${fn.name}" executes a raw CPI via invoke/invoke_signed using unchecked account "${progField.name}" (${progField.typeExpr}) without validating its program ID.`,
            remediation:
              'Use Anchor Program<\'info, System> / Program<\'info, Token> with CpiContext::new(...), or explicitly assert require_keys_eq!(program.key(), expected_program::ID) before invoking.',
            fixExample: `// In Accounts struct:\npub target_program: Program<'info, System>,\n// In handler:\nsystem_program::transfer(CpiContext::new(ctx.accounts.target_program.to_account_info(), ...), amount)?;`,
          });
        }
      }

      // AP-SEC-006: Unchecked arithmetic (+, -, *, +=, -=, *=) on balance/amount/lamport variables
      const trimmedClean = cleaned.trim();
      if (
        trimmedClean.length > 0 &&
        !trimmedClean.startsWith('#[') &&
        !trimmedClean.startsWith('use ') &&
        !trimmedClean.startsWith('pub fn ') &&
        !trimmedClean.startsWith('fn ') &&
        !trimmedClean.startsWith('const ')
      ) {
        // Mask arrows '->' so they are never treated as '-'
        const noArrows = trimmedClean.replace(/->/g, '  ');
        const hasUnsafeOp =
          /(\+=|-=|\*=|(?<![=!<>+\-*/])\s[+\-*]\s(?!=))/.test(noArrows);
        const usesSafeMath =
          /\b(checked_add|checked_sub|checked_mul|checked_div|saturating_add|saturating_sub|saturating_mul)\b/.test(
            noArrows,
          );
        if (hasUnsafeOp && !usesSafeMath && FINANCIAL_IDENT_RE.test(noArrows)) {
          findings.push({
            ruleId: 'AP-SEC-006',
            title: 'Unchecked Arithmetic on Financial / Balance Value',
            severity: 'HIGH',
            cwe: 'CWE-190',
            source: 'rust',
            file: rustFile,
            line: bl.lineNo,
            column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name,
            snippet: bl.text.trim(),
            message: `Handler "${fn.name}" performs unchecked arithmetic ("${bl.text.trim()}") on a financial/balance expression. In Rust release builds without overflow-checks = true, integers silently wrap.`,
            remediation:
              'Replace +, -, *, +=, -=, *= with checked_add / checked_sub / checked_mul returning a custom Anchor error (e.g., MathOverflow / InsufficientFunds) and enable overflow-checks = true in Cargo.toml.',
            fixExample: `vault.balance = vault.balance.checked_sub(amount).ok_or(VaultError::InsufficientFunds)?;`,
          });
        }
      }

      // AP-SEC-007: Manual account closing without data zeroing / discriminator poisoning (Account Revival)
      const isZeroLamportDrain =
        /(lamports\s*\(\s*\)\s*\.borrow_mut\(\)\s*=\s*0|try_borrow_mut_lamports\(\)\?\s*=\s*0|\*\*.*lamports.*=\s*0)/.test(
          cleaned,
        );
      const isCloseFullDrain =
        /close/i.test(fn.name) &&
        /\.sub_lamports\s*\(\s*[^)]*lamports/i.test(cleaned);

      if (isZeroLamportDrain || isCloseFullDrain) {
        const hasDiscriminatorPoison =
          /CLOSED_ACCOUNT_DISCRIMINATOR|255\s*;\s*8|0xff\s*;\s*8/.test(fn.fullBody);
        const hasDataZeroAndAssign =
          /\.fill\s*\(\s*0\s*\)/.test(fn.fullBody) &&
          /\.assign\s*\(\s*&?\s*system_program::ID/.test(fn.fullBody);

        if (!hasDiscriminatorPoison && !hasDataZeroAndAssign) {
          findings.push({
            ruleId: 'AP-SEC-007',
            title: 'Account Revival Risk via Incomplete Manual Account Closure',
            severity: 'HIGH',
            cwe: 'CWE-672',
            source: 'rust',
            file: rustFile,
            line: bl.lineNo,
            column: Math.max(1, bl.text.search(/\S/) + 1),
            symbol: fn.name,
            snippet: bl.text.trim(),
            message: `Handler "${fn.name}" manually drains lamports without zeroing account data, writing CLOSED_ACCOUNT_DISCRIMINATOR, and reassigning ownership to system_program::ID. An attacker can refund rent in the same transaction to revive the account.`,
            remediation:
              'Use Anchor\'s built-in #[account(mut, has_one = authority, close = authority)] constraint, which safely transfers lamports, zeroes data, writes CLOSED_ACCOUNT_DISCRIMINATOR, and reassigns owner.',
            fixExample: `#[account(mut, has_one = authority, close = authority)]\npub vault: Account<'info, Vault>,`,
          });
        }
      }

      // AP-SEC-008 (Handler): Pubkey::create_program_address without canonical find_program_address
      if (/\bPubkey::create_program_address\s*\(/.test(cleaned)) {
        const hasCanonicalCheck = /\bfind_program_address\s*\(/.test(fn.fullBody);
        if (!hasCanonicalCheck) {
          findings.push({
            ruleId: 'AP-SEC-008',
            title: 'Non-Canonical PDA Derivation via Pubkey::create_program_address',
            severity: 'HIGH',
            cwe: 'CWE-345',
            source: 'rust',
            file: rustFile,
            line: bl.lineNo,
            column: Math.max(1, bl.text.search(/Pubkey::create_program_address/) + 1),
            symbol: fn.name,
            snippet: bl.text.trim(),
            message: `Handler "${fn.name}" calls Pubkey::create_program_address directly without verifying the canonical bump via find_program_address or Anchor's bump constraint. Attackers can supply lower bumps (e.g., 254 instead of 255) to forge duplicate shadow PDAs.`,
            remediation:
              'Derive the canonical PDA using Pubkey::find_program_address(...) or Anchor\'s #[account(seeds = [...], bump)] constraint.',
            fixExample: `let (expected_pda, canonical_bump) = Pubkey::find_program_address(&[b"vault", authority.key().as_ref()], ctx.program_id);`,
          });
        }
      }
    }
  }

  // ---- IDL-LEVEL SECURITY & RUST <-> IDL CROSS-CHECKS ----
  if (parsedIdl) {
    const idlTarget = idlFile ?? 'target/idl/program.json';

    // IDL-only privileged signer check & bump arg check
    for (const ix of parsedIdl.instructions) {
      for (const acc of ix.accounts) {
        if (
          PRIVILEGED_NAME_RE.test(acc.name) &&
          !acc.signer &&
          !acc.pda &&
          !acc.address
        ) {
          // Only add IDL finding if Rust did not already report same symbol/rule or report as cross-check
          const alreadyFoundInRust = findings.some(
            (f) =>
              f.ruleId === 'AP-SEC-001' &&
              f.source === 'rust' &&
              f.symbol.toLowerCase().endsWith(`.${acc.name.toLowerCase()}`),
          );
          if (!alreadyFoundInRust) {
            findings.push({
              ruleId: 'AP-SEC-001',
              title: 'IDL Declares Privileged Account Without Signer Flag',
              severity: 'CRITICAL',
              cwe: 'CWE-862',
              source: 'idl',
              file: idlTarget,
              line: 1,
              column: 1,
              symbol: `${ix.name}.${acc.name}`,
              snippet: `instruction=${ix.name}, account=${acc.name}, signer=false, writable=${String(acc.writable)}`,
              message: `IDL instruction "${ix.name}" marks privileged account "${acc.name}" with signer: false.`,
              remediation: `Change "${acc.name}" to Signer<'info> in Rust and regenerate the Anchor IDL.`,
              fixExample: `pub ${acc.name}: Signer<'info>,`,
            });
          } else {
            crossChecks.push({
              check: `IDL-Rust Signer Sync (${ix.name}.${acc.name})`,
              status: 'FAIL',
              detail: `Both Rust source and IDL confirm "${acc.name}" in "${ix.name}" is missing signer verification.`,
            });
          }
        }
      }

      // Check user-supplied bump argument in IDL
      for (const arg of ix.args) {
        if (/^(custom_)?bump$|_bump$/i.test(arg.name) && arg.type === 'u8') {
          const alreadyFoundBump = findings.some(
            (f) =>
              f.ruleId === 'AP-SEC-008' &&
              f.source === 'rust' &&
              toSnakeCase(f.symbol.split('.')[0] ?? '') === ix.canonicalName,
          );
          if (!alreadyFoundBump) {
            findings.push({
              ruleId: 'AP-SEC-008',
              title: 'IDL Exposes User-Supplied u8 Bump Argument',
              severity: 'MEDIUM',
              cwe: 'CWE-345',
              source: 'idl',
              file: idlTarget,
              line: 1,
              column: 1,
              symbol: `${ix.name}.args.${arg.name}`,
              snippet: `arg ${arg.name}: u8 in instruction ${ix.name}`,
              message: `IDL instruction "${ix.name}" accepts raw u8 bump argument "${arg.name}". Verify the program enforces canonical PDA bump derivation rather than trusting caller input.`,
              remediation:
                'Remove caller-supplied bump args and use Anchor ctx.bumps or stored canonical bump.',
              fixExample: `#[account(seeds = [...], bump)]\npub pda: Account<'info, State>,`,
            });
          }
        }
      }
    }

    // Rust <-> IDL instruction surface parity check
    if (rustSource) {
      const rustIxNames = new Set(
        functions.filter((f) => f.contextStruct !== null).map((f) => toSnakeCase(f.name)),
      );
      const idlIxNames = new Set(parsedIdl.instructions.map((ix) => ix.canonicalName));

      const missingInRust = [...idlIxNames].filter((n) => !rustIxNames.has(n));
      const missingInIdl = [...rustIxNames].filter((n) => !idlIxNames.has(n));

      if (missingInRust.length === 0 && missingInIdl.length === 0) {
        crossChecks.push({
          check: 'Instruction Surface Parity (Rust <-> IDL)',
          status: 'PASS',
          detail: `All ${idlIxNames.size} instructions match 1:1 between Rust source and Anchor IDL.`,
        });
      } else {
        crossChecks.push({
          check: 'Instruction Surface Parity (Rust <-> IDL)',
          status: 'WARN',
          detail: `Drift detected — in IDL only: [${missingInRust.join(', ') || 'none'}]; in Rust only: [${missingInIdl.join(', ') || 'none'}].`,
        });
      }

      if (parsedIdl.summary.discriminatorMismatches === 0) {
        crossChecks.push({
          check: 'SHA-256 Anchor Discriminator Integrity',
          status: 'PASS',
          detail: 'All declared IDL discriminators match canonical Anchor SHA-256 hashes.',
        });
      } else {
        crossChecks.push({
          check: 'SHA-256 Anchor Discriminator Integrity',
          status: 'FAIL',
          detail: `${parsedIdl.summary.discriminatorMismatches} discriminator mismatch(es) found in IDL.`,
        });
      }
    }
  }

  // Sort findings by severity then line number
  const sevOrder: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4,
  };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.line - b.line);

  const counts = {
    critical: findings.filter((f) => f.severity === 'CRITICAL').length,
    high: findings.filter((f) => f.severity === 'HIGH').length,
    medium: findings.filter((f) => f.severity === 'MEDIUM').length,
    low: findings.filter((f) => f.severity === 'LOW').length,
    info: findings.filter((f) => f.severity === 'INFO').length,
    total: findings.length,
  };

  const rawRisk = findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0);
  const riskScore = Math.min(100, rawRisk);

  return {
    targetFile: rustSource ? rustFile : (idlFile ?? 'inline-idl'),
    idlFile,
    passed: counts.critical === 0 && counts.high === 0,
    riskScore,
    rulesEvaluated: 8,
    counts,
    findings,
    crossChecks,
  };
}

export function formatSecurityMarkdown(report: SecurityScanReport): string {
  const lines: string[] = [];
  lines.push(`# AnchorPulse Security Pre-Flight Report`);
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
    lines.push('| Severity | Rule | Location | Symbol | Issue |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(
        `| **${f.severity}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | \`${f.symbol}\` | ${f.title} |`,
      );
    }
    lines.push('');
    lines.push('## Detailed Remediation');
    for (const f of report.findings) {
      lines.push(`### ${f.ruleId} — ${f.title} (\`${f.file}:${f.line}\`)`);
      lines.push(f.message);
      lines.push('');
      lines.push(`**Fix:** ${f.remediation}`);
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
