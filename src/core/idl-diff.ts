import { discriminatorsEqual } from './crypto-solana.ts';
import { parseAnchorIdl } from './idl-parser.ts';
import type {
  DiffChange,
  IdlDiffReport,
  NormalizedIdl,
  NormalizedPda,
} from './types.ts';

function serializePda(pda: NormalizedPda | undefined): string {
  if (!pda) return 'none';
  return JSON.stringify({
    seeds: pda.seeds.map((s) => ({
      kind: s.kind,
      value: s.value ?? null,
      path: s.path ?? null,
      account: s.account ?? null,
    })),
    program: pda.program ?? null,
  });
}

export function diffAnchorIdls(
  baseInput: NormalizedIdl | string | unknown,
  targetInput: NormalizedIdl | string | unknown,
): IdlDiffReport {
  const base: NormalizedIdl =
    typeof baseInput === 'object' &&
    baseInput !== null &&
    'summary' in baseInput &&
    'format' in baseInput
      ? (baseInput as NormalizedIdl)
      : parseAnchorIdl(baseInput);

  const target: NormalizedIdl =
    typeof targetInput === 'object' &&
    targetInput !== null &&
    'summary' in targetInput &&
    'format' in targetInput
      ? (targetInput as NormalizedIdl)
      : parseAnchorIdl(targetInput);

  const changes: DiffChange[] = [];

  // AP-DIFF-001: Program address change
  if (base.address !== target.address) {
    changes.push({
      ruleId: 'AP-DIFF-001',
      severity: 'BREAKING',
      category: 'program',
      path: 'program.address',
      message: `Program address changed from "${base.address ?? 'null'}" to "${target.address ?? 'null'}".`,
      before: base.address,
      after: target.address,
      remediation:
        'Update declare_id!(), Anchor.toml, client SDKs, and PDA derivations before deploying.',
    });
  }

  // Instructions diff matched by canonical snake_case name
  const baseIxMap = new Map(base.instructions.map((ix) => [ix.canonicalName, ix]));
  const targetIxMap = new Map(target.instructions.map((ix) => [ix.canonicalName, ix]));

  for (const [ixName, baseIx] of baseIxMap) {
    const targetIx = targetIxMap.get(ixName);
    if (!targetIx) {
      changes.push({
        ruleId: 'AP-DIFF-002',
        severity: 'BREAKING',
        category: 'instruction',
        path: `instructions.${ixName}`,
        message: `Instruction "${baseIx.name}" was removed.`,
        before: baseIx.name,
        after: null,
        remediation:
          'Restore the instruction or release a new major program version and migrate downstream callers.',
      });
      continue;
    }

    // AP-DIFF-003: Instruction discriminator change
    const baseDisc = baseIx.declaredDiscriminator ?? baseIx.expectedDiscriminator;
    const targetDisc = targetIx.declaredDiscriminator ?? targetIx.expectedDiscriminator;
    if (!discriminatorsEqual(baseDisc, targetDisc)) {
      changes.push({
        ruleId: 'AP-DIFF-003',
        severity: 'BREAKING',
        category: 'discriminator',
        path: `instructions.${ixName}.discriminator`,
        message: `Instruction "${ixName}" 8-byte discriminator changed from [${baseDisc.join(',')}] to [${targetDisc.join(',')}].`,
        before: baseDisc,
        after: targetDisc,
        remediation:
          'All existing transaction builders and CPI callers will fail with InstructionFallbackNotFound unless updated.',
      });
    }

    // Account order, additions, removals, signer/writable/PDA changes
    const maxAccLen = Math.max(baseIx.accounts.length, targetIx.accounts.length);
    const baseAccByName = new Map(baseIx.accounts.map((a, idx) => [a.name, { acc: a, idx }]));
    const targetAccByName = new Map(targetIx.accounts.map((a, idx) => [a.name, { acc: a, idx }]));

    for (const [accName, baseEntry] of baseAccByName) {
      const targetEntry = targetAccByName.get(accName);
      if (!targetEntry) {
        changes.push({
          ruleId: 'AP-DIFF-004',
          severity: 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}`,
          message: `Account "${accName}" (index ${baseEntry.idx}) was removed from instruction "${ixName}".`,
          before: baseEntry.acc,
          after: null,
          remediation:
            'Keep account positions backward-compatible or bump client SDK major version.',
        });
        continue;
      }

      if (baseEntry.idx !== targetEntry.idx) {
        changes.push({
          ruleId: 'AP-DIFF-004',
          severity: 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}`,
          message: `Account "${accName}" in "${ixName}" moved from index ${baseEntry.idx} to ${targetEntry.idx}.`,
          before: baseEntry.idx,
          after: targetEntry.idx,
          remediation:
            'Solana instruction AccountMeta arrays are positional. Reordering accounts breaks raw transactions and CPIs.',
        });
      }

      // AP-DIFF-005: Signer flag change (true -> false is CRITICAL security regression)
      if (baseEntry.acc.signer !== targetEntry.acc.signer) {
        const droppedSigner = baseEntry.acc.signer && !targetEntry.acc.signer;
        changes.push({
          ruleId: 'AP-DIFF-005',
          severity: droppedSigner ? 'CRITICAL' : 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}.signer`,
          message: droppedSigner
            ? `SECURITY REGRESSION: Account "${accName}" in "${ixName}" dropped its signer requirement (true -> false).`
            : `Account "${accName}" in "${ixName}" now requires signer (false -> true).`,
          before: baseEntry.acc.signer,
          after: targetEntry.acc.signer,
          remediation: droppedSigner
            ? 'Verify whether Signer<\'info> was accidentally removed; missing signer allows unauthorized execution.'
            : 'Update all clients and CPI callers to sign transactions with this account.',
        });
      }

      // AP-DIFF-006: Writable flag change
      if (baseEntry.acc.writable !== targetEntry.acc.writable) {
        changes.push({
          ruleId: 'AP-DIFF-006',
          severity: 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}.writable`,
          message: `Account "${accName}" in "${ixName}" changed writable flag (${String(baseEntry.acc.writable)} -> ${String(targetEntry.acc.writable)}).`,
          before: baseEntry.acc.writable,
          after: targetEntry.acc.writable,
          remediation:
            'Update AccountMeta.isWritable on all clients; writable mismatches fail Anchor runtime constraint checks.',
        });
      }

      // AP-DIFF-009: PDA seed schema change
      const basePdaSig = serializePda(baseEntry.acc.pda);
      const targetPdaSig = serializePda(targetEntry.acc.pda);
      if (basePdaSig !== targetPdaSig && (baseEntry.acc.pda || targetEntry.acc.pda)) {
        changes.push({
          ruleId: 'AP-DIFF-009',
          severity: 'BREAKING',
          category: 'pda',
          path: `instructions.${ixName}.accounts.${accName}.pda`,
          message: `PDA seed schema changed on account "${accName}" in "${ixName}".`,
          before: baseEntry.acc.pda ?? null,
          after: targetEntry.acc.pda ?? null,
          remediation:
            'Changing PDA seeds derives a different on-chain address and orphans existing accounts unless migrated.',
        });
      }
    }

    for (const [accName, targetEntry] of targetAccByName) {
      if (!baseAccByName.has(accName)) {
        const isOptionalAtEnd =
          targetEntry.acc.optional && targetEntry.idx >= baseIx.accounts.length;
        changes.push({
          ruleId: isOptionalAtEnd ? 'AP-DIFF-011' : 'AP-DIFF-004',
          severity: isOptionalAtEnd ? 'NON_BREAKING' : 'BREAKING',
          category: 'account',
          path: `instructions.${ixName}.accounts.${accName}`,
          message: isOptionalAtEnd
            ? `Optional account "${accName}" appended at index ${targetEntry.idx} in "${ixName}".`
            : `Required account "${accName}" inserted at index ${targetEntry.idx} in "${ixName}" (total accounts ${baseIx.accounts.length} -> ${maxAccLen}).`,
          before: null,
          after: targetEntry.acc,
          remediation: isOptionalAtEnd
            ? 'No action required for legacy callers; new clients can pass the optional account.'
            : 'Update all client instruction builders to supply the new account at the exact index.',
        });
      }
    }

    // AP-DIFF-007: Instruction arguments diff
    if (baseIx.args.length !== targetIx.args.length) {
      changes.push({
        ruleId: 'AP-DIFF-007',
        severity: 'BREAKING',
        category: 'arg',
        path: `instructions.${ixName}.args`,
        message: `Instruction "${ixName}" argument count changed (${baseIx.args.length} -> ${targetIx.args.length}).`,
        before: baseIx.args.map((a) => `${a.name}:${a.type}`),
        after: targetIx.args.map((a) => `${a.name}:${a.type}`),
        remediation:
          'Borsh instruction serialization depends on exact argument count and order. Update clients.',
      });
    } else {
      for (let i = 0; i < baseIx.args.length; i++) {
        const bArg = baseIx.args[i]!;
        const tArg = targetIx.args[i]!;
        if (bArg.type !== tArg.type) {
          changes.push({
            ruleId: 'AP-DIFF-007',
            severity: 'BREAKING',
            category: 'arg',
            path: `instructions.${ixName}.args.${bArg.name}`,
            message: `Argument #${i} ("${bArg.name}") in "${ixName}" changed type from "${bArg.type}" to "${tArg.type}".`,
            before: `${bArg.name}: ${bArg.type}`,
            after: `${tArg.name}: ${tArg.type}`,
            remediation:
              'Type changes alter Borsh byte layout and break transaction deserialization.',
          });
        } else if (bArg.name !== tArg.name) {
          changes.push({
            ruleId: 'AP-DIFF-010',
            severity: 'WARN',
            category: 'arg',
            path: `instructions.${ixName}.args.${bArg.name}`,
            message: `Argument #${i} in "${ixName}" renamed from "${bArg.name}" to "${tArg.name}" (same type "${bArg.type}").`,
            before: bArg.name,
            after: tArg.name,
            remediation: 'Verify named-argument SDK bindings and generated TypeScript types.',
          });
        }
      }
    }
  }

  // Newly added instructions
  for (const [ixName, targetIx] of targetIxMap) {
    if (!baseIxMap.has(ixName)) {
      changes.push({
        ruleId: 'AP-DIFF-011',
        severity: 'NON_BREAKING',
        category: 'instruction',
        path: `instructions.${ixName}`,
        message: `New instruction "${targetIx.name}" added (${targetIx.accounts.length} accounts, ${targetIx.args.length} args).`,
        before: null,
        after: targetIx.name,
        remediation: 'Regenerate client IDL types if callers need the new instruction.',
      });
    }
  }

  // AP-DIFF-008: On-chain account struct layout & discriminator diff
  const baseAccDefs = new Map(base.accounts.map((a) => [a.name, a]));
  const targetAccDefs = new Map(target.accounts.map((a) => [a.name, a]));

  for (const [accName, baseAcc] of baseAccDefs) {
    const targetAcc = targetAccDefs.get(accName);
    if (!targetAcc) {
      changes.push({
        ruleId: 'AP-DIFF-008',
        severity: 'BREAKING',
        category: 'layout',
        path: `accounts.${accName}`,
        message: `Account type "${accName}" was removed from IDL.`,
        before: accName,
        after: null,
        remediation:
          'Indexers and clients deserializing existing on-chain accounts of this type will fail.',
      });
      continue;
    }

    const baseDisc = baseAcc.declaredDiscriminator ?? baseAcc.expectedDiscriminator;
    const targetDisc = targetAcc.declaredDiscriminator ?? targetAcc.expectedDiscriminator;
    if (!discriminatorsEqual(baseDisc, targetDisc)) {
      changes.push({
        ruleId: 'AP-DIFF-008',
        severity: 'BREAKING',
        category: 'discriminator',
        path: `accounts.${accName}.discriminator`,
        message: `Account "${accName}" discriminator changed from [${baseDisc.join(',')}] to [${targetDisc.join(',')}].`,
        before: baseDisc,
        after: targetDisc,
        remediation: 'Existing on-chain PDAs cannot be deserialized under a new discriminator.',
      });
    }

    const baseFieldSig = baseAcc.fields.map((f) => `${f.name}:${f.type}`);
    const targetFieldSig = targetAcc.fields.map((f) => `${f.name}:${f.type}`);
    if (JSON.stringify(baseFieldSig) !== JSON.stringify(targetFieldSig)) {
      changes.push({
        ruleId: 'AP-DIFF-008',
        severity: 'BREAKING',
        category: 'layout',
        path: `accounts.${accName}.fields`,
        message: `Account "${accName}" Borsh struct layout changed (${baseAcc.estimatedBytes ?? 'dynamic'}B -> ${targetAcc.estimatedBytes ?? 'dynamic'}B).`,
        before: baseFieldSig,
        after: targetFieldSig,
        remediation:
          'Existing on-chain state requires an explicit realloc/migration instruction before upgrade.',
      });
    }
  }

  for (const [accName] of targetAccDefs) {
    if (!baseAccDefs.has(accName)) {
      changes.push({
        ruleId: 'AP-DIFF-011',
        severity: 'NON_BREAKING',
        category: 'layout',
        path: `accounts.${accName}`,
        message: `New account type "${accName}" added.`,
        before: null,
        after: accName,
        remediation: 'No migration needed for existing accounts.',
      });
    }
  }

  // AP-DIFF-010: Error code stability
  const baseErrs = new Map(base.errors.map((e) => [e.name, e]));
  const targetErrs = new Map(target.errors.map((e) => [e.name, e]));
  for (const [errName, bErr] of baseErrs) {
    const tErr = targetErrs.get(errName);
    if (!tErr) {
      changes.push({
        ruleId: 'AP-DIFF-010',
        severity: 'WARN',
        category: 'error',
        path: `errors.${errName}`,
        message: `Custom error "${errName}" (code ${bErr.code}) was removed.`,
        before: bErr,
        after: null,
        remediation: 'Ensure client error parsers handle removed error codes gracefully.',
      });
    } else if (bErr.code !== tErr.code) {
      changes.push({
        ruleId: 'AP-DIFF-010',
        severity: 'WARN',
        category: 'error',
        path: `errors.${errName}.code`,
        message: `Error "${errName}" code shifted from ${bErr.code} to ${tErr.code}.`,
        before: bErr.code,
        after: tErr.code,
        remediation: 'Always append new variants to the end of #[error_code] enum to keep codes stable.',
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
    baseProgram: {
      name: base.name,
      version: base.version,
      format: base.format,
      address: base.address,
    },
    targetProgram: {
      name: target.name,
      version: target.version,
      format: target.format,
      address: target.address,
    },
    hasBreakingChanges: counts.critical > 0 || counts.breaking > 0,
    hasSecurityRegressions: counts.critical > 0,
    counts,
    changes,
  };
}

export function formatDiffMarkdown(report: IdlDiffReport): string {
  const lines: string[] = [];
  lines.push(`# AnchorPulse IDL Diff Report`);
  lines.push('');
  lines.push(
    `- **Base:** \`${report.baseProgram.name}\` v\`${report.baseProgram.version}\` (${report.baseProgram.format})`,
  );
  lines.push(
    `- **Target:** \`${report.targetProgram.name}\` v\`${report.targetProgram.version}\` (${report.targetProgram.format})`,
  );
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
