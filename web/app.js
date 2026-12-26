import {
  buildSarifFromDiff,
  buildSarifFromSecurity,
  derivePdaBlueprint,
  diffAnchorIdls,
  parseAnchorIdl,
  scanAnchorSecurity,
} from './engine.js';
import { EMBEDDED_FIXTURES } from './fixtures.js';

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function clearAndAppend(container, nodes) {
  container.replaceChildren(...nodes);
}

function severityBadgeClass(sev) {
  const key = String(sev || 'info').toLowerCase();
  if (key === 'critical' || key === 'fail') return 'badge badge-critical';
  if (key === 'high' || key === 'breaking') return 'badge badge-high';
  if (key === 'warn' || key === 'medium') return 'badge badge-warn';
  if (key === 'pass' || key === 'non_breaking') return 'badge badge-pass';
  return 'badge badge-info';
}

function makeKpiTile(label, value, toneClass) {
  const tile = el('div', 'kpi-tile');
  tile.appendChild(el('span', 'kpi-label', label));
  tile.appendChild(el('span', toneClass ? `kpi-value ${toneClass}` : 'kpi-value', value));
  return tile;
}

function setError(boxId, message) {
  const box = document.getElementById(boxId);
  if (!box) return;
  if (!message) {
    box.textContent = '';
    box.classList.add('is-hidden');
  } else {
    box.textContent = message;
    box.classList.remove('is-hidden');
  }
}

// --- TAB NAVIGATION ---
function switchTab(tabName) {
  const tabs = ['inspect', 'diff', 'security', 'pda'];
  for (const name of tabs) {
    const btn = document.getElementById(`tab-btn-${name}`);
    const panel = document.getElementById(`panel-${name}`);
    const active = name === tabName;
    if (btn) {
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    if (panel) {
      panel.classList.toggle('is-hidden', !active);
    }
  }
}

// --- PANEL 1: IDL INSPECTOR ---
function runInspect() {
  setError('inspect-error', '');
  const raw = document.getElementById('inspect-input').value;
  const badge = document.getElementById('inspect-format-badge');
  const kpis = document.getElementById('inspect-kpis');
  const diags = document.getElementById('inspect-diagnostics');
  const ixList = document.getElementById('inspect-instructions');
  const accList = document.getElementById('inspect-accounts');

  try {
    const idl = parseAnchorIdl(raw);
    badge.textContent = `${idl.name} v${idl.version} · ${idl.format}`;

    clearAndAppend(kpis, [
      makeKpiTile('Instructions', idl.summary.instructionCount),
      makeKpiTile('Accounts', idl.summary.accountTypeCount),
      makeKpiTile('Signer Refs', idl.summary.signerAccountRefs, 'kpi-pass'),
      makeKpiTile('PDA Refs', idl.summary.pdaAccountRefs),
      makeKpiTile(
        'Disc Mismatches',
        idl.summary.discriminatorMismatches,
        idl.summary.discriminatorMismatches > 0 ? 'kpi-fail' : 'kpi-pass',
      ),
    ]);

    const diagNodes = idl.diagnostics.map((d) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', d.code));
      head.appendChild(el('span', severityBadgeClass(d.severity), d.severity));
      card.appendChild(head);
      card.appendChild(el('p', 'item-meta', d.message));
      return card;
    });
    clearAndAppend(diags, diagNodes);

    const ixNodes = idl.instructions.map((ix) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `ix: ${ix.name}`));
      head.appendChild(
        el(
          'span',
          ix.discriminatorValid ? 'badge badge-pass' : 'badge badge-critical',
          ix.discriminatorValid ? 'SHA-256 DISC OK' : 'DISC MISMATCH',
        ),
      );
      card.appendChild(head);

      const disc = ix.declaredDiscriminator ?? ix.expectedDiscriminator;
      card.appendChild(el('p', 'item-meta', `Discriminator: [${disc.join(', ')}]`));

      const argsText = ix.args.length > 0
        ? ix.args.map((a) => `${a.name}: ${a.type}`).join(', ')
        : 'none';
      card.appendChild(el('p', 'item-meta', `Args: ${argsText}`));

      const tags = el('div', 'tag-row');
      for (const acc of ix.accounts) {
        const flags = [
          acc.signer ? 'SIGNER' : null,
          acc.writable ? 'MUT' : null,
          acc.pda ? 'PDA' : null,
          acc.address ? 'FIXED' : null,
        ].filter(Boolean);
        const label = flags.length ? `${acc.name} [${flags.join('·')}]` : acc.name;
        tags.appendChild(
          el('span', acc.signer ? 'badge badge-pass' : acc.pda ? 'badge badge-info' : 'badge badge-warn', label),
        );
      }
      card.appendChild(tags);
      return card;
    });
    clearAndAppend(ixList, ixNodes);

    const accNodes = idl.accounts.map((acc) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `account struct: ${acc.name}`));
      head.appendChild(
        el(
          'span',
          'badge badge-info',
          acc.estimatedBytes !== null ? `${acc.estimatedBytes} bytes (incl. 8B disc)` : 'dynamic size',
        ),
      );
      card.appendChild(head);
      const fieldStr = acc.fields.map((f) => `${f.name}: ${f.type}`).join(' | ');
      card.appendChild(el('p', 'item-meta', fieldStr || 'No fields resolved'));
      return card;
    });
    clearAndAppend(accList, accNodes);
  } catch (err) {
    badge.textContent = 'Parse Error';
    setError('inspect-error', err.message);
  }
}

// --- PANEL 2: IDL DIFF ---
let lastDiffReport = null;

function runDiff() {
  setError('diff-error', '');
  const baseRaw = document.getElementById('diff-base-input').value;
  const targetRaw = document.getElementById('diff-target-input').value;
  const verdictBadge = document.getElementById('diff-verdict-badge');
  const kpis = document.getElementById('diff-kpis');
  const results = document.getElementById('diff-results');
  const sarifWrap = document.getElementById('diff-sarif-wrap');

  try {
    const report = diffAnchorIdls(baseRaw, targetRaw);
    lastDiffReport = report;
    sarifWrap.classList.add('is-hidden');

    verdictBadge.textContent = report.hasSecurityRegressions
      ? 'CRITICAL SECURITY REGRESSION'
      : report.hasBreakingChanges
        ? 'BREAKING CHANGES'
        : 'BACKWARD COMPATIBLE';

    clearAndAppend(kpis, [
      makeKpiTile('Critical', report.counts.critical, report.counts.critical > 0 ? 'kpi-fail' : 'kpi-pass'),
      makeKpiTile('Breaking', report.counts.breaking, report.counts.breaking > 0 ? 'kpi-warn' : 'kpi-pass'),
      makeKpiTile('Warn', report.counts.warn),
      makeKpiTile('Non-Breaking', report.counts.nonBreaking, 'kpi-pass'),
      makeKpiTile('Total Changes', report.counts.total),
    ]);

    if (report.changes.length === 0) {
      clearAndAppend(results, [el('div', 'item-card', 'Zero differences detected between Base and Target IDLs.')]);
      return;
    }

    const nodes = report.changes.map((c) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `${c.ruleId} · ${c.path}`));
      head.appendChild(el('span', severityBadgeClass(c.severity), c.severity));
      card.appendChild(head);
      card.appendChild(el('p', 'item-meta', c.message));
      card.appendChild(el('p', 'item-meta', `Remediation: ${c.remediation}`));
      return card;
    });
    clearAndAppend(results, nodes);
  } catch (err) {
    verdictBadge.textContent = 'Diff Error';
    setError('diff-error', err.message);
  }
}

function toggleDiffSarif() {
  if (!lastDiffReport) runDiff();
  if (!lastDiffReport) return;
  const wrap = document.getElementById('diff-sarif-wrap');
  const out = document.getElementById('diff-sarif-output');
  out.textContent = JSON.stringify(buildSarifFromDiff(lastDiffReport), null, 2);
  wrap.classList.remove('is-hidden');
}

// --- PANEL 3: SECURITY PRE-FLIGHT ---
let lastScanReport = null;

function runSecurityScan() {
  setError('scan-error', '');
  const rustSource = document.getElementById('scan-rust-input').value;
  const idlText = document.getElementById('scan-idl-input').value.trim();
  const gateBadge = document.getElementById('scan-gate-badge');
  const kpis = document.getElementById('scan-kpis');
  const ccBox = document.getElementById('scan-crosschecks');
  const findBox = document.getElementById('scan-findings');
  const sarifWrap = document.getElementById('scan-sarif-wrap');

  try {
    const report = scanAnchorSecurity({
      rustSource,
      rustFile: 'program.rs',
      idl: idlText || undefined,
      idlFile: idlText ? 'program.idl.json' : undefined,
    });
    lastScanReport = report;
    sarifWrap.classList.add('is-hidden');

    gateBadge.textContent = report.passed ? 'GATE PASS (0 BLOCKERS)' : `GATE FAIL (RISK ${report.riskScore}/100)`;

    clearAndAppend(kpis, [
      makeKpiTile('Gate', report.passed ? 'PASS' : 'FAIL', report.passed ? 'kpi-pass' : 'kpi-fail'),
      makeKpiTile('Risk Score', `${report.riskScore}/100`, report.riskScore > 0 ? 'kpi-fail' : 'kpi-pass'),
      makeKpiTile('Critical', report.counts.critical, report.counts.critical > 0 ? 'kpi-fail' : 'kpi-pass'),
      makeKpiTile('High', report.counts.high, report.counts.high > 0 ? 'kpi-warn' : 'kpi-pass'),
      makeKpiTile('Rules Checked', report.rulesEvaluated),
    ]);

    const ccNodes = report.crossChecks.map((cc) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', cc.check));
      head.appendChild(el('span', severityBadgeClass(cc.status), cc.status));
      card.appendChild(head);
      card.appendChild(el('p', 'item-meta', cc.detail));
      return card;
    });
    clearAndAppend(ccBox, ccNodes);

    if (report.findings.length === 0) {
      const okCard = el('div', 'item-card');
      okCard.appendChild(el('span', 'badge badge-pass', 'CLEAN'));
      okCard.appendChild(el('p', 'item-meta', 'All 8 AnchorPulse security pre-flight rules passed with 0 findings.'));
      clearAndAppend(findBox, [okCard]);
      return;
    }

    const fNodes = report.findings.map((f) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `${f.ruleId} · ${f.symbol} (L${f.line})`));
      head.appendChild(el('span', severityBadgeClass(f.severity), `${f.severity} · ${f.cwe}`));
      card.appendChild(head);
      card.appendChild(el('p', 'item-meta', f.message));
      card.appendChild(el('pre', 'code-output', `// Offending code (line ${f.line}):\n${f.snippet}\n\n// Recommended fix:\n${f.fixExample}`));
      return card;
    });
    clearAndAppend(findBox, fNodes);
  } catch (err) {
    gateBadge.textContent = 'Scan Error';
    setError('scan-error', err.message);
  }
}

function toggleScanSarif() {
  if (!lastScanReport) runSecurityScan();
  if (!lastScanReport) return;
  const wrap = document.getElementById('scan-sarif-wrap');
  const out = document.getElementById('scan-sarif-output');
  out.textContent = JSON.stringify(buildSarifFromSecurity(lastScanReport), null, 2);
  wrap.classList.remove('is-hidden');
}

// --- PANEL 4: PDA BLUEPRINT STUDIO ---
function runPda() {
  setError('pda-error', '');
  const programId = document.getElementById('pda-program-id').value;
  const seedsRaw = document.getElementById('pda-seeds-json').value;
  const bumpBadge = document.getElementById('pda-bump-badge');
  const summary = document.getElementById('pda-summary');
  const rustOut = document.getElementById('pda-rust-snippet');
  const tsOut = document.getElementById('pda-ts-snippet');

  try {
    const seeds = JSON.parse(seedsRaw);
    const res = derivePdaBlueprint(programId, seeds);
    bumpBadge.textContent = `Canonical Bump: ${res.canonicalBump}`;
    clearAndAppend(summary, [
      makeKpiTile('Canonical PDA', res.pdaAddress, 'kpi-pass'),
      makeKpiTile('Canonical Bump', res.canonicalBump),
      makeKpiTile('Curve Attempts', res.attemptsChecked),
    ]);
    rustOut.textContent = res.anchorConstraintSnippet;
    tsOut.textContent = res.typescriptSnippet;
  } catch (err) {
    bumpBadge.textContent = 'Error';
    setError('pda-error', err.message);
  }
}

function loadPdaVaultPreset() {
  document.getElementById('pda-program-id').value = 'Vau1tSecuRe11111111111111111111111111111111';
  document.getElementById('pda-seeds-json').value = JSON.stringify(
    [
      { kind: 'utf8', value: 'vault', label: 'prefix' },
      { kind: 'pubkey', value: '11111111111111111111111111111111', label: 'authority' },
      { kind: 'u64le', value: '1', label: 'vault_id' },
    ],
    null,
    2,
  );
  runPda();
}

function loadPdaWsolPreset() {
  document.getElementById('pda-program-id').value = 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s';
  document.getElementById('pda-seeds-json').value = JSON.stringify(
    [
      { kind: 'utf8', value: 'metadata', label: 'prefix' },
      { kind: 'pubkey', value: 'metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s', label: 'metadata_program' },
      { kind: 'pubkey', value: 'So11111111111111111111111111111111111111112', label: 'wsol_mint' },
    ],
    null,
    2,
  );
  runPda();
}

function init() {
  // Tab buttons
  for (const btn of document.querySelectorAll('.tab-btn')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  // Inspector controls
  document.getElementById('btn-load-secure-idl').addEventListener('click', () => {
    document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.secureIdl;
    runInspect();
  });
  document.getElementById('btn-load-legacy-idl').addEventListener('click', () => {
    document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.secureLegacyIdl;
    runInspect();
  });
  document.getElementById('btn-load-vuln-idl').addEventListener('click', () => {
    document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
    runInspect();
  });
  document.getElementById('btn-run-inspect').addEventListener('click', runInspect);

  // Diff controls
  document.getElementById('btn-diff-preset-sec-vuln').addEventListener('click', () => {
    document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.secureIdl;
    document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
    runDiff();
  });
  document.getElementById('btn-diff-preset-legacy-v30').addEventListener('click', () => {
    document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.secureLegacyIdl;
    document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.secureIdl;
    runDiff();
  });
  document.getElementById('btn-run-diff').addEventListener('click', runDiff);
  document.getElementById('btn-export-diff-sarif').addEventListener('click', toggleDiffSarif);

  // Security controls
  document.getElementById('btn-scan-preset-vuln').addEventListener('click', () => {
    document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.vulnerableRust;
    document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
    runSecurityScan();
  });
  document.getElementById('btn-scan-preset-secure').addEventListener('click', () => {
    document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.secureRust;
    document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.secureIdl;
    runSecurityScan();
  });
  document.getElementById('btn-run-scan').addEventListener('click', runSecurityScan);
  document.getElementById('btn-export-scan-sarif').addEventListener('click', toggleScanSarif);

  // PDA controls
  document.getElementById('btn-pda-preset-vault').addEventListener('click', loadPdaVaultPreset);
  document.getElementById('btn-pda-preset-wsol').addEventListener('click', loadPdaWsolPreset);
  document.getElementById('btn-run-pda').addEventListener('click', runPda);

  // Initial hydrated state across all 4 workbenches
  document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.secureIdl;
  runInspect();

  document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.secureIdl;
  document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
  runDiff();

  document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.vulnerableRust;
  document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
  runSecurityScan();

  loadPdaWsolPreset();
}

init();
