import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  anchorDiscriminator,
  base58Decode,
  base58Encode,
  decodePubkey,
  estimateRentExemptLamports,
  findProgramAddress,
  formatLamportsAsSol,
  isOnEd25519Curve,
  isValidPubkey,
} from '../src/core/crypto-solana.ts';
import { diffAnchorIdls, formatDiffMarkdown } from '../src/core/idl-diff.ts';
import { parseAnchorIdl } from '../src/core/idl-parser.ts';
import { derivePdaBlueprint } from '../src/core/pda-blueprint.ts';
import { diffReportToSarif, securityReportToSarif } from '../src/core/sarif.ts';
import { scanAnchorSecurity } from '../src/core/security-scanner.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const secureIdlRaw = readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.idl.json'), 'utf8');
const legacyIdlRaw = readFileSync(
  join(ROOT, 'fixtures/vault-secure/vault_secure_legacy.idl.json'),
  'utf8',
);
const vulnIdlRaw = readFileSync(
  join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json'),
  'utf8',
);
const vulnRustRaw = readFileSync(
  join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'),
  'utf8',
);
const stakingV1Raw = readFileSync(
  join(ROOT, 'fixtures/token2022-staking/staking_pool_v1.idl.json'),
  'utf8',
);
const stakingV2Raw = readFileSync(
  join(ROOT, 'fixtures/token2022-staking/staking_pool_v2_upgrade.idl.json'),
  'utf8',
);

describe('Solana Cryptographic Primitives & Canonical PDA Derivation', () => {
  it('round-trips Base58 including leading zero bytes', () => {
    const sys = '11111111111111111111111111111111';
    const bytes = decodePubkey(sys);
    assert.equal(bytes.length, 32);
    assert.ok(bytes.every((b) => b === 0));
    assert.equal(base58Encode(bytes), sys);

    const token = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
    assert.equal(base58Encode(base58Decode(token)), token);
    assert.equal(isValidPubkey(token), true);
    assert.equal(isValidPubkey('invalid-0OIl-pubkey'), false);
  });

  it('correctly distinguishes Ed25519 on-curve keys vs off-curve PDAs', () => {
    assert.equal(isOnEd25519Curve(decodePubkey('11111111111111111111111111111111')), true);
    assert.equal(
      isOnEd25519Curve(decodePubkey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA')),
      true,
    );
    // Mainnet Metaplex Metadata PDA for Wrapped SOL must be OFF curve
    assert.equal(
      isOnEd25519Curve(decodePubkey('6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X')),
      false,
    );
  });

  it('derives exact Solana Mainnet Metaplex Metadata PDAs for WSOL and USDC', () => {
    const METAPLEX = 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s';
    const WSOL = 'So11111111111111111111111111111111111111112';
    const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

    const wsolPda = derivePdaBlueprint(METAPLEX, [
      { kind: 'utf8', value: 'metadata', label: 'prefix' },
      { kind: 'pubkey', value: METAPLEX, label: 'metadata_program' },
      { kind: 'pubkey', value: WSOL, label: 'wsol_mint' },
    ]);
    assert.equal(wsolPda.pdaAddress, '6dM4TqWyWJsbx7obrdLcviBkTafD5E8av61zfU6jq57X');
    assert.equal(wsolPda.canonicalBump, 255);
    assert.match(wsolPda.anchorConstraintSnippet, /seeds = \[b"metadata"/);
    assert.match(wsolPda.typescriptSnippet, /findProgramAddressSync/);

    const usdcPda = derivePdaBlueprint(METAPLEX, [
      { kind: 'utf8', value: 'metadata' },
      { kind: 'pubkey', value: METAPLEX },
      { kind: 'pubkey', value: USDC },
    ]);
    assert.equal(usdcPda.pdaAddress, '5x38Kp4hvdomTCnCrAny4UtMUt5rQBdB6px2K1Ui45Wq');
    assert.equal(usdcPda.canonicalBump, 255);
  });

  it('skips on-curve candidate bumps and finds canonical bump < 255 when needed', () => {
    const pid = 'Vau1tSecuRe11111111111111111111111111111111';
    let foundSub255 = false;
    for (let i = 0; i < 64; i++) {
      const res = findProgramAddress([new TextEncoder().encode(`vault_${i}`)], pid);
      assert.equal(isOnEd25519Curve(res.bytes), false);
      if (res.bump < 255) {
        foundSub255 = true;
        assert.equal(res.onCurveBumpsSkipped.length, 255 - res.bump);
        assert.equal(res.attemptsChecked, 256 - res.bump);
        break;
      }
    }
    assert.equal(foundSub255, true, 'Expected at least one seed in 0..63 to hit on-curve at bump 255');
  });

  it('computes canonical Anchor SHA-256 8-byte discriminators', () => {
    assert.deepEqual(anchorDiscriminator('global', 'initialize_vault'), [48, 191, 163, 44, 71, 129, 63, 164]);
    assert.deepEqual(anchorDiscriminator('global', 'initializeVault'), [48, 191, 163, 44, 71, 129, 63, 164]);
    assert.deepEqual(anchorDiscriminator('account', 'VaultState'), [228, 196, 82, 165, 98, 210, 235, 152]);
  });

  it('computes exact Solana runtime rent-exempt lamports for standard & VaultState account sizes', () => {
    assert.equal(estimateRentExemptLamports(0), 890_880);
    assert.equal(formatLamportsAsSol(890_880), '0.00089088 SOL');
    assert.equal(estimateRentExemptLamports(57), 1_287_600); // VaultState = 57 B
    assert.equal(formatLamportsAsSol(1_287_600), '0.00128760 SOL');
    assert.equal(estimateRentExemptLamports(82), 1_461_600); // SPL Mint = 82 B
    assert.equal(estimateRentExemptLamports(165), 2_039_280); // SPL Token Account = 165 B
    assert.equal(estimateRentExemptLamports(85), 1_482_480); // StakePool = 85 B
    assert.equal(estimateRentExemptLamports(97), 1_566_000); // UserStakePosition = 97 B
    assert.throws(() => estimateRentExemptLamports(-1));
  });
});

describe('Anchor IDL Parser (v0.30+ and Legacy)', () => {
  it('parses Anchor v0.30+ secure vault IDL with 0 discriminator mismatches, Account-Matrix INIT flags, and 57-byte VaultState rent', () => {
    const parsed = parseAnchorIdl(secureIdlRaw);
    assert.equal(parsed.format, 'anchor-v0.30+');
    assert.equal(parsed.name, 'treasury_vault');
    assert.equal(parsed.summary.instructionCount, 4);
    assert.equal(parsed.summary.accountTypeCount, 1);
    assert.equal(parsed.summary.signerAccountRefs, 4);
    assert.equal(parsed.summary.pdaAccountRefs, 4);
    assert.equal(parsed.summary.discriminatorMismatches, 0);
    assert.equal(parsed.instructions[0]?.discriminatorPreimage, 'global:initialize_vault');
    assert.equal(parsed.instructions[0]?.discriminatorHex, '30bfa32c47813fa4');
    assert.equal(parsed.instructions[0]?.accounts[0]?.isInit, true);
    assert.equal(parsed.instructions[0]?.accounts[1]?.isInit, false);
    assert.equal(parsed.instructions[1]?.accounts[0]?.isInit, false);
    assert.equal(parsed.accounts[0]?.estimatedBytes, 57); // 8 + 32 + 8 + 8 + 1
    assert.equal(parsed.accounts[0]?.rentExemptLamports, 1_287_600);
    assert.equal(parsed.accounts[0]?.rentExemptSol, '0.00128760 SOL');
    assert.equal(parsed.accounts[0]?.layoutOffsets.length, 5);
    assert.equal(parsed.accounts[0]?.layoutOffsets[0]?.name, '[discriminator]');
    assert.equal(parsed.accounts[0]?.layoutOffsets[4]?.offset, 56);
  });

  it('parses Legacy v0.29 IDL and normalizes camelCase names + publicKey -> pubkey', () => {
    const parsed = parseAnchorIdl(legacyIdlRaw);
    assert.equal(parsed.format, 'anchor-legacy');
    assert.equal(parsed.address, 'Vau1tSecuRe11111111111111111111111111111111');
    assert.equal(parsed.instructions[0]?.canonicalName, 'initialize_vault');
    assert.equal(parsed.instructions[0]?.accounts[1]?.signer, true);
    assert.equal(parsed.accounts[0]?.fields[0]?.type, 'pubkey');
    assert.equal(parsed.accounts[0]?.estimatedBytes, 57);
  });

  it('detects tampered instruction & account discriminators and invalid pubkeys', () => {
    const mutated = JSON.parse(secureIdlRaw);
    mutated.address = 'not-a-valid-key';
    mutated.instructions[0].discriminator = [1, 2, 3, 4, 5, 6, 7, 8];
    const parsed = parseAnchorIdl(mutated);
    assert.equal(parsed.summary.discriminatorMismatches, 1);
    assert.ok(parsed.diagnostics.some((d) => d.code === 'AP-IDL-002'));
    assert.ok(parsed.diagnostics.some((d) => d.code === 'AP-IDL-003'));
  });
});

describe('Anchor IDL Diff Engine & SARIF 2.1.0 Output', () => {
  it('reports zero changes when comparing identical IDLs', () => {
    const report = diffAnchorIdls(secureIdlRaw, secureIdlRaw);
    assert.equal(report.hasBreakingChanges, false);
    assert.equal(report.hasSecurityRegressions, false);
    assert.equal(report.counts.total, 0);
  });

  it('detects breaking changes and CRITICAL signer regression between secure & vulnerable IDLs', () => {
    const report = diffAnchorIdls(secureIdlRaw, vulnIdlRaw);
    assert.equal(report.hasBreakingChanges, true);
    assert.equal(report.hasSecurityRegressions, true);
    assert.equal(report.counts.critical, 1);

    const ruleIds = new Set(report.changes.map((c) => c.ruleId));
    for (const expected of [
      'AP-DIFF-001',
      'AP-DIFF-004',
      'AP-DIFF-005',
      'AP-DIFF-006',
      'AP-DIFF-007',
      'AP-DIFF-009',
      'AP-DIFF-010',
      'AP-DIFF-011',
    ]) {
      assert.ok(ruleIds.has(expected), `Expected diff rule ${expected}`);
    }

    const md = formatDiffMarkdown(report);
    assert.match(md, /CRITICAL SECURITY REGRESSION/);

    const sarif = diffReportToSarif(report, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json');
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]?.tool.driver.name, 'AnchorPulse');
    assert.equal(sarif.runs[0]?.results.length, report.changes.length);
  });

  it('detects removed instruction (AP-DIFF-002), discriminator change (AP-DIFF-003), and struct layout change (AP-DIFF-008)', () => {
    const mutated = JSON.parse(secureIdlRaw);
    mutated.instructions.pop(); // remove close_vault
    mutated.instructions[0].discriminator = [9, 9, 9, 9, 9, 9, 9, 9];
    mutated.types[0].type.fields.push({ name: 'paused', type: 'bool' });
    const report = diffAnchorIdls(secureIdlRaw, mutated);
    const rules = new Set(report.changes.map((c) => c.ruleId));
    assert.ok(rules.has('AP-DIFF-002'));
    assert.ok(rules.has('AP-DIFF-003'));
    assert.ok(rules.has('AP-DIFF-008'));
  });

  it('parses Token-2022 Staking Pool v1 IDL cleanly and flags CRITICAL signer drop + PDA seed shift on v2 upgrade diff', () => {
    const parsedV1 = parseAnchorIdl(stakingV1Raw);
    assert.equal(parsedV1.summary.discriminatorMismatches, 0);
    assert.equal(parsedV1.accounts[0]?.name, 'StakePool');
    assert.equal(parsedV1.accounts[0]?.estimatedBytes, 85);
    assert.equal(parsedV1.accounts[0]?.rentExemptLamports, 1_482_480);
    assert.equal(parsedV1.accounts[1]?.name, 'UserStakePosition');
    assert.equal(parsedV1.accounts[1]?.estimatedBytes, 97);
    assert.equal(parsedV1.accounts[1]?.rentExemptLamports, 1_566_000);

    const diff = diffAnchorIdls(stakingV1Raw, stakingV2Raw);
    assert.equal(diff.hasBreakingChanges, true);
    assert.equal(diff.hasSecurityRegressions, true);
    assert.equal(diff.counts.critical, 1);
    const rules = new Set(diff.changes.map((c) => c.ruleId));
    assert.ok(rules.has('AP-DIFF-005'), 'Must catch CRITICAL signer drop on update_reward_rate.admin');
    assert.ok(rules.has('AP-DIFF-009'), 'Must catch PDA seed shift stake_pool -> stake_pool_v2');
    assert.ok(rules.has('AP-DIFF-008'), 'Must catch StakePool Borsh layout change 85B -> 93B');
    assert.ok(rules.has('AP-DIFF-007'), 'Must catch update_reward_rate arg widening u16 -> u64');
    assert.ok(rules.has('AP-DIFF-011'), 'Must record non-breaking claim_transfer_fee addition');
  });

  it('emits valid SARIF 2.1.0 from security scan reports', () => {
    const scan = scanAnchorSecurity({
      rustSource: vulnRustRaw,
      rustFile: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
      idl: vulnIdlRaw,
      idlFile: 'fixtures/vault-vulnerable/vault_vulnerable.idl.json',
    });
    const sarif = securityReportToSarif(scan);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]?.tool.driver.version, '1.1.0');
    assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
    assert.ok((sarif.runs[0]?.tool.driver.rules.length ?? 0) >= 8);
    assert.equal(sarif.runs[0]?.results.length, scan.findings.length);
    for (const res of sarif.runs[0]!.results) {
      assert.ok((res.locations[0]?.physicalLocation.region.startLine ?? 0) >= 1);
    }
  });
});
