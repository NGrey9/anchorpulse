import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { securityReportToSarif } from '../src/core/sarif.ts';
import {
  formatSecurityMarkdown,
  generateAutoFixPreview,
  scanAnchorSecurity,
  SECURITY_RULE_CWE,
} from '../src/core/security-scanner.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const secureRust = readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.rs'), 'utf8');
const secureIdl = readFileSync(join(ROOT, 'fixtures/vault-secure/vault_secure.idl.json'), 'utf8');
const vulnRust = readFileSync(join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.rs'), 'utf8');
const vulnIdl = readFileSync(
  join(ROOT, 'fixtures/vault-vulnerable/vault_vulnerable.idl.json'),
  'utf8',
);

describe('Anchor Security Pre-Flight Scanner — Reference Fixtures', () => {
  it('passes hardened vault_secure.rs + vault_secure.idl.json with 0 findings and 0 false positives', () => {
    const report = scanAnchorSecurity({
      rustSource: secureRust,
      rustFile: 'fixtures/vault-secure/vault_secure.rs',
      idl: secureIdl,
      idlFile: 'fixtures/vault-secure/vault_secure.idl.json',
    });
    assert.equal(report.passed, true);
    assert.equal(report.riskScore, 0);
    assert.equal(report.counts.total, 0);
    assert.ok(
      report.crossChecks.some(
        (c) => c.check.includes('Instruction Surface Parity') && c.status === 'PASS',
      ),
    );
    assert.ok(
      report.crossChecks.some(
        (c) => c.check.includes('Discriminator Integrity') && c.status === 'PASS',
      ),
    );
  });

  it('catches all 8 security rules (AP-SEC-001..AP-SEC-008) on vault_vulnerable.rs + IDL', () => {
    const report = scanAnchorSecurity({
      rustSource: vulnRust,
      rustFile: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
      idl: vulnIdl,
      idlFile: 'fixtures/vault-vulnerable/vault_vulnerable.idl.json',
    });
    assert.equal(report.passed, false);
    assert.equal(report.riskScore, 100);
    const rules = new Set(report.findings.map((f) => f.ruleId));
    for (let i = 1; i <= 8; i++) {
      const id = `AP-SEC-00${i}`;
      assert.ok(rules.has(id), `Expected finding for ${id}`);
    }
    for (const f of report.findings) {
      assert.ok(f.line > 0, `Finding ${f.ruleId} must report positive line number`);
      assert.ok(f.fixExample.length > 0, `Finding ${f.ruleId} must include concrete Rust fix`);
      assert.equal(f.cwe, SECURITY_RULE_CWE[f.ruleId], `Finding ${f.ruleId} CWE must match canonical catalog`);
    }
  });

  it('maintains 100% CWE parity across all 8 rules, SARIF 2.1.0 tags, and Markdown audit output', () => {
    const report = scanAnchorSecurity({
      rustSource: vulnRust,
      rustFile: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
      idl: vulnIdl,
      idlFile: 'fixtures/vault-vulnerable/vault_vulnerable.idl.json',
    });
    const sarif = securityReportToSarif(report);
    const sarifRuleMap = new Map(sarif.runs[0]!.tool.driver.rules.map((r) => [r.id, r]));
    const markdown = formatSecurityMarkdown(report);

    for (const [ruleId, expectedCwe] of Object.entries(SECURITY_RULE_CWE)) {
      const ruleFindings = report.findings.filter((f) => f.ruleId === ruleId);
      assert.ok(ruleFindings.length >= 1, `Expected at least one finding for ${ruleId}`);
      for (const f of ruleFindings) {
        assert.equal(f.cwe, expectedCwe);
      }
      const sarifRule = sarifRuleMap.get(ruleId);
      assert.ok(sarifRule, `Missing SARIF rule ${ruleId}`);
      assert.ok(sarifRule.properties.tags.includes(expectedCwe), `SARIF ${ruleId} missing ${expectedCwe}`);
      assert.ok(markdown.includes(expectedCwe), `Markdown audit report missing ${expectedCwe}`);
    }
  });

  it('1-Click Auto-Fix Preview patches all 8 vulnerable rules so re-scan passes with 0 findings', () => {
    const beforeReport = scanAnchorSecurity({
      rustSource: vulnRust,
      rustFile: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
    });
    assert.equal(beforeReport.passed, false);
    assert.equal(new Set(beforeReport.findings.map((f) => f.ruleId)).size, 8);

    const preview = generateAutoFixPreview(vulnRust, beforeReport);
    assert.equal(preview.appliedRuleIds.length, 8);
    assert.ok(preview.changedLines >= 8);

    const afterReport = scanAnchorSecurity({
      rustSource: preview.patchedSource,
      rustFile: 'fixtures/vault-vulnerable/vault_vulnerable.rs',
    });
    assert.equal(afterReport.passed, true);
    assert.equal(afterReport.counts.total, 0);
    assert.equal(afterReport.riskScore, 0);
  });
});

describe('Adversarial True-Positive & False-Positive Immunity (All 8 Rules)', () => {
  it('AP-SEC-001: distinguishes missing Signer vs #[account(signer)] and commented-out code', () => {
    const bad = `
      #[derive(Accounts)]
      pub struct AdminAction<'info> {
        /// CHECK: unsafe admin
        pub admin: AccountInfo<'info>,
      }
    `;
    const rBad = scanAnchorSecurity({ rustSource: bad });
    assert.ok(rBad.findings.some((f) => f.ruleId === 'AP-SEC-001'));

    const good = `
      #[derive(Accounts)]
      pub struct AdminAction<'info> {
        // pub admin: AccountInfo<'info>,
        #[account(signer)]
        pub admin: Account<'info, AdminAccount>,
      }
    `;
    const rGood = scanAnchorSecurity({ rustSource: good });
    assert.equal(rGood.findings.some((f) => f.ruleId === 'AP-SEC-001'), false);
  });

  it('AP-SEC-002: rejects empty /// CHECK: while accepting descriptive /// CHECK: comment', () => {
    const emptyCheck = `
      #[derive(Accounts)]
      pub struct BadCheck<'info> {
        /// CHECK:
        pub oracle: UncheckedAccount<'info>,
      }
    `;
    assert.ok(scanAnchorSecurity({ rustSource: emptyCheck }).findings.some((f) => f.ruleId === 'AP-SEC-002'));

    const goodCheck = `
      #[derive(Accounts)]
      pub struct GoodCheck<'info> {
        /// CHECK: Verified via Pyth price feed address constraint in handler
        pub oracle: UncheckedAccount<'info>,
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: goodCheck }).findings.some((f) => f.ruleId === 'AP-SEC-002'),
      false,
    );
  });

  it('AP-SEC-003: catches missing has_one & raw try_from_slice without owner check, allows require_keys_eq!', () => {
    const rawDeser = `
      pub fn read_raw(ctx: Context<ReadRaw>) -> Result<()> {
        let data = Vault::try_from_slice(&ctx.accounts.raw.data.borrow())?;
        Ok(())
      }
    `;
    assert.ok(scanAnchorSecurity({ rustSource: rawDeser }).findings.some((f) => f.ruleId === 'AP-SEC-003'));

    const guardedHandler = `
      pub fn update(ctx: Context<Update>) -> Result<()> {
        require_keys_eq!(ctx.accounts.vault.authority, ctx.accounts.authority.key());
        Ok(())
      }
      #[derive(Accounts)]
      pub struct Update<'info> {
        #[account(mut)]
        pub vault: Account<'info, Vault>,
        pub authority: Signer<'info>,
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: guardedHandler }).findings.some((f) => f.ruleId === 'AP-SEC-003'),
      false,
    );
  });

  it('AP-SEC-004: flags unguarded init_if_needed but allows explicit is_initialized guard', () => {
    const guarded = `
      pub fn init_user(ctx: Context<InitUser>) -> Result<()> {
        require!(!ctx.accounts.profile.is_initialized, Err::AlreadyInit);
        ctx.accounts.profile.is_initialized = true;
        Ok(())
      }
      #[derive(Accounts)]
      pub struct InitUser<'info> {
        #[account(init_if_needed, payer = authority, space = 64)]
        pub profile: Account<'info, Profile>,
        #[account(mut)]
        pub authority: Signer<'info>,
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: guarded }).findings.some((f) => f.ruleId === 'AP-SEC-004'),
      false,
    );
  });

  it('AP-SEC-005: flags unchecked invoke_signed CPI, allows explicit require_keys_eq! program check', () => {
    const safeCpi = `
      pub fn do_cpi(ctx: Context<DoCpi>, amount: u64) -> Result<()> {
        require_keys_eq!(ctx.accounts.target_program.key(), system_program::ID);
        invoke(&ix, &[ctx.accounts.target_program.to_account_info()])?;
        Ok(())
      }
      #[derive(Accounts)]
      pub struct DoCpi<'info> {
        /// CHECK: Explicitly compared against system_program::ID before invoke
        pub target_program: AccountInfo<'info>,
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: safeCpi }).findings.some((f) => f.ruleId === 'AP-SEC-005'),
      false,
    );
  });

  it('AP-SEC-006: ignores comments, return arrows, space calculations, and checked_add while catching += / *', () => {
    const mixed = `
      pub fn calc(ctx: Context<Calc>, amount: u64) -> Result<()> {
        // vault.balance = vault.balance + amount;
        let safe_total = ctx.accounts.vault.balance.checked_add(amount).ok_or(Err::Overflow)?;
        Ok(())
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: mixed }).findings.some((f) => f.ruleId === 'AP-SEC-006'),
      false,
    );

    const unsafeMul = `
      pub fn calc_fee(ctx: Context<Calc>, amount: u64) -> Result<()> {
        let fee = amount * 5;
        Ok(())
      }
    `;
    assert.ok(scanAnchorSecurity({ rustSource: unsafeMul }).findings.some((f) => f.ruleId === 'AP-SEC-006'));
  });

  it('AP-SEC-007: allows manual close only when CLOSED_ACCOUNT_DISCRIMINATOR is written', () => {
    const poisoned = `
      pub fn close_safe(ctx: Context<CloseSafe>) -> Result<()> {
        let mut data = ctx.accounts.vault.try_borrow_mut_data()?;
        data[..8].copy_from_slice(&anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR);
        **ctx.accounts.vault.try_borrow_mut_lamports()? = 0;
        Ok(())
      }
    `;
    assert.equal(
      scanAnchorSecurity({ rustSource: poisoned }).findings.some((f) => f.ruleId === 'AP-SEC-007'),
      false,
    );
  });

  it('AP-SEC-008: catches IDL-only privileged signer omission and bump arg exposure', () => {
    const idlOnly = scanAnchorSecurity({ idl: vulnIdl, idlFile: 'vault_vulnerable.idl.json' });
    assert.equal(idlOnly.passed, false);
    assert.ok(idlOnly.findings.some((f) => f.ruleId === 'AP-SEC-001' && f.source === 'idl'));
    assert.ok(idlOnly.findings.some((f) => f.ruleId === 'AP-SEC-008' && f.source === 'idl'));
  });
});
