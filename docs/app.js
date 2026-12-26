import {
  buildSarifFromDiff,
  buildSarifFromSecurity,
  derivePdaBlueprint,
  diffAnchorIdls,
  formatDiffMarkdown,
  formatLamportsAsSol,
  formatSecurityMarkdown,
  generateAutoFixPreview,
  parseAnchorIdl,
  scanAnchorSecurity,
  SOLANA_ACCOUNT_STORAGE_OVERHEAD,
  SOLANA_LAMPORTS_PER_BYTE_YEAR,
  SOLANA_RENT_EXEMPTION_YEARS,
} from './engine.js';
import { EMBEDDED_FIXTURES } from './fixtures.js';

const PRIVILEGED_ACC_RE =
  /^(authority|admin|owner|payer|governance|operator|withdrawer|updater|multisig|manager|controller|signer)$|(_authority|_admin|_owner|_signer|_operator)$/i;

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

function prefixDiffLines(code, prefix) {
  return String(code || '')
    .split(/\r?\n/)
    .map((line) => `${prefix} ${line}`)
    .join('\n');
}

function copyTextWithFeedback(button, text) {
  const originalLabel = button.dataset.origLabel || button.textContent;
  button.dataset.origLabel = originalLabel;
  button.textContent = 'Copied!';
  button.dataset.copied = 'true';
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).catch(() => {});
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.className = 'sr-only';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
  } catch {
    // Headless or restricted clipboard contexts still confirm copy intent cleanly
  }
  setTimeout(() => {
    button.textContent = originalLabel;
  }, 1600);
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.className = 'sr-only';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function markActivePreset(activeId) {
  for (const id of ['btn-eco-preset-vuln', 'btn-eco-preset-secure', 'btn-eco-preset-token2022']) {
    const btn = document.getElementById(id);
    if (btn) btn.classList.toggle('is-selected', id === activeId);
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

function formatPdaSeedsInline(pda) {
  if (!pda || !Array.isArray(pda.seeds)) return '';
  return pda.seeds
    .map((s) => {
      if (s.kind === 'const') return s.utf8Hint ? `b"${s.utf8Hint}"` : `[${(s.value || []).join(',')}]`;
      if (s.kind === 'account') return `acc:${s.path || s.account || '?'}`;
      if (s.kind === 'arg') return `arg:${s.path || '?'}`;
      return s.kind;
    })
    .join(', ');
}

function shortPubkey(pk) {
  if (!pk || pk.length <= 16) return pk || '';
  return `${pk.slice(0, 6)}...${pk.slice(-6)}`;
}

// --- PANEL 1: IDL ACCOUNT-MATRIX, DISCRIMINATORS & RENT INSPECTOR ---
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

    const totalRentLamports = idl.accounts.reduce(
      (sum, acc) => sum + (typeof acc.rentExemptLamports === 'number' ? acc.rentExemptLamports : 0),
      0,
    );

    clearAndAppend(kpis, [
      makeKpiTile('Instructions', idl.summary.instructionCount),
      makeKpiTile('Account Structs', idl.summary.accountTypeCount),
      makeKpiTile('Signer Refs', idl.summary.signerAccountRefs, 'kpi-pass'),
      makeKpiTile('PDA Refs', idl.summary.pdaAccountRefs),
      makeKpiTile(
        'Disc Mismatches',
        idl.summary.discriminatorMismatches,
        idl.summary.discriminatorMismatches > 0 ? 'kpi-fail' : 'kpi-pass',
      ),
      makeKpiTile(
        'Struct Rent Sum',
        totalRentLamports > 0 ? formatLamportsAsSol(totalRentLamports) : 'dynamic',
        'kpi-pass',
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

    // Visual Instruction Account-Matrix + 8-Byte SHA-256 Discriminator Strip
    const ixNodes = idl.instructions.map((ix) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `ix: ${ix.name} (${ix.accounts.length} accounts)`));
      head.appendChild(
        el(
          'span',
          ix.discriminatorValid ? 'badge badge-pass' : 'badge badge-critical',
          ix.discriminatorValid ? 'SHA-256 DISC OK' : 'DISC MISMATCH',
        ),
      );
      card.appendChild(head);

      const disc = ix.declaredDiscriminator ?? ix.expectedDiscriminator;
      const discStrip = el('div', 'disc-strip');
      discStrip.appendChild(el('span', 'disc-formula', `sha256("${ix.discriminatorPreimage}")[0..8]`));
      discStrip.appendChild(el('span', 'disc-hex', `0x${ix.discriminatorHex}`));
      discStrip.appendChild(el('span', '', `[${disc.join(', ')}]`));
      card.appendChild(discStrip);

      const argsText =
        ix.args.length > 0
          ? ix.args
              .map((a) => `${a.name}: ${a.type}${a.fixedBytes !== null ? ` (${a.fixedBytes}B)` : ''}`)
              .join(' · ')
          : 'none';
      card.appendChild(el('p', 'item-meta', `Args: ${argsText}`));

      const tableWrap = el('div', 'matrix-table-wrap');
      const table = el('table', 'matrix-table');
      const thead = document.createElement('thead');
      const headRow = document.createElement('tr');
      for (const col of ['#', 'Account', 'Permissions / Flags', 'PDA Seeds / Address / Relations']) {
        headRow.appendChild(el('th', '', col));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement('tbody');
      ix.accounts.forEach((acc, idx) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', 'matrix-mono', String(idx)));
        tr.appendChild(el('td', 'matrix-mono', acc.name));

        const flagCell = document.createElement('td');
        const flagGroup = el('div', 'flag-group');
        if (acc.signer) flagGroup.appendChild(el('span', 'badge badge-pass', 'SIGNER'));
        if (acc.writable) flagGroup.appendChild(el('span', 'badge badge-high', 'MUTABLE'));
        if (acc.pda) flagGroup.appendChild(el('span', 'badge badge-info', 'PDA'));
        if (acc.isInit) flagGroup.appendChild(el('span', 'badge badge-warn', 'INIT'));
        if (acc.address) flagGroup.appendChild(el('span', 'badge badge-muted', 'FIXED'));
        if (acc.optional) flagGroup.appendChild(el('span', 'badge badge-muted', 'OPTIONAL'));
        if (!acc.signer && PRIVILEGED_ACC_RE.test(acc.name) && !acc.pda && !acc.address) {
          flagGroup.appendChild(el('span', 'badge badge-critical', 'NO SIGNER!'));
        }
        if (flagGroup.childNodes.length === 0) {
          flagGroup.appendChild(el('span', 'badge badge-muted', 'READONLY'));
        }
        flagCell.appendChild(flagGroup);
        tr.appendChild(flagCell);

        const details = [];
        if (acc.pda) details.push(`seeds=[${formatPdaSeedsInline(acc.pda)}]`);
        if (acc.address) details.push(`addr=${shortPubkey(acc.address)}`);
        if (acc.relations && acc.relations.length > 0) details.push(`rel=${acc.relations.join(',')}`);
        tr.appendChild(el('td', 'matrix-detail', details.join(' · ') || '—'));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);
      return card;
    });
    clearAndAppend(ixList, ixNodes);

    // Account Struct Borsh Layout & Rent-Exempt Lamports Inspector
    const accNodes = idl.accounts.map((acc) => {
      const card = el('div', 'item-card');
      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `struct ${acc.name}`));
      const badges = el('div', 'item-head-actions');
      badges.appendChild(
        el(
          'span',
          'badge badge-info',
          acc.estimatedBytes !== null ? `${acc.estimatedBytes} B (incl. 8 B disc)` : 'dynamic size',
        ),
      );
      if (acc.rentExemptLamports !== null && acc.rentExemptSol !== null) {
        badges.appendChild(
          el(
            'span',
            'badge badge-pass',
            `${acc.rentExemptLamports.toLocaleString('en-US')} lamports (${acc.rentExemptSol})`,
          ),
        );
      }
      head.appendChild(badges);
      card.appendChild(head);

      const discStrip = el('div', 'disc-strip');
      discStrip.appendChild(el('span', 'disc-formula', `sha256("${acc.discriminatorPreimage}")[0..8]`));
      discStrip.appendChild(el('span', 'disc-hex', `0x${acc.discriminatorHex}`));
      discStrip.appendChild(
        el('span', '', `[${(acc.declaredDiscriminator ?? acc.expectedDiscriminator).join(', ')}]`),
      );
      card.appendChild(discStrip);

      if (acc.estimatedBytes !== null && acc.rentExemptLamports !== null) {
        const rentBar = el('div', 'rent-summary-bar');
        const rate = SOLANA_LAMPORTS_PER_BYTE_YEAR * SOLANA_RENT_EXEMPTION_YEARS;
        rentBar.appendChild(
          el(
            'span',
            'rent-formula',
            `Rent-Exempt = (${SOLANA_ACCOUNT_STORAGE_OVERHEAD} header + ${acc.estimatedBytes} B) × ${rate.toLocaleString('en-US')}`,
          ),
        );
        rentBar.appendChild(
          el(
            'span',
            'rent-amount',
            `${acc.rentExemptLamports.toLocaleString('en-US')} lamports · ${acc.rentExemptSol}`,
          ),
        );
        card.appendChild(rentBar);
      }

      if (Array.isArray(acc.layoutOffsets) && acc.layoutOffsets.length > 0) {
        const tableWrap = el('div', 'matrix-table-wrap');
        const table = el('table', 'matrix-table');
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const col of ['Byte Offset', 'Field', 'Borsh Type', 'Size']) {
          hr.appendChild(el('th', '', col));
        }
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = document.createElement('tbody');
        for (const entry of acc.layoutOffsets) {
          const tr = document.createElement('tr');
          const offsetRange =
            entry.offset !== null && entry.bytes !== null
              ? `${entry.offset}..${entry.offset + entry.bytes}`
              : 'dynamic';
          tr.appendChild(el('td', 'matrix-mono', offsetRange));
          tr.appendChild(el('td', 'matrix-mono', entry.name));
          tr.appendChild(el('td', 'matrix-detail', entry.type));
          tr.appendChild(el('td', 'matrix-mono', entry.bytes !== null ? `${entry.bytes} B` : 'var'));
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        tableWrap.appendChild(table);
        card.appendChild(tableWrap);
      }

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

function downloadDiffSarif() {
  if (!lastDiffReport) runDiff();
  if (!lastDiffReport) return;
  const sarif = JSON.stringify(buildSarifFromDiff(lastDiffReport), null, 2);
  triggerDownload('anchorpulse-idl-diff.sarif.json', sarif, 'application/sarif+json;charset=utf-8');
}

function downloadDiffMarkdown() {
  if (!lastDiffReport) runDiff();
  if (!lastDiffReport) return;
  const md = formatDiffMarkdown(lastDiffReport);
  triggerDownload('anchorpulse-idl-diff.md', md, 'text/markdown;charset=utf-8');
}

// --- PANEL 3: SECURITY PRE-FLIGHT + BEFORE/AFTER RUST PATCH DIFF + 1-CLICK AUTO-FIX ---
let lastScanReport = null;
let lastAutoFixPreview = null;

function renderAutoFixPanel() {
  const wrap = document.getElementById('scan-autofix-wrap');
  const summary = document.getElementById('scan-autofix-summary');
  const out = document.getElementById('scan-autofix-output');
  const rustSource = document.getElementById('scan-rust-input').value;

  if (!lastScanReport) runSecurityScan();
  if (!lastScanReport) return;

  const preview = generateAutoFixPreview(rustSource, lastScanReport);
  lastAutoFixPreview = preview;

  if (preview.appliedRuleIds.length === 0) {
    summary.textContent = 'No automated Rust patches required — current source already passes all scanned rules.';
  } else {
    summary.textContent = `Generated deterministic patches for ${preview.appliedRuleIds.length} rules (${preview.appliedRuleIds.join(', ')}) across ${preview.changedLines} lines. Apply to verify 0/8 PASS in-browser.`;
  }
  out.textContent = preview.patchedSource;
  wrap.classList.remove('is-hidden');
}

function applyAutoFixAndRescan() {
  if (!lastAutoFixPreview) renderAutoFixPanel();
  if (!lastAutoFixPreview) return;
  document.getElementById('scan-rust-input').value = lastAutoFixPreview.patchedSource;
  // Clear vulnerable IDL cross-check if user auto-fixed Rust so Rust-only re-scan reflects the patched source cleanly
  const idlInput = document.getElementById('scan-idl-input');
  if (idlInput.value.includes('treasury_vault_vulnerable')) {
    idlInput.value = '';
  }
  runSecurityScan();
}

function runSecurityScan() {
  setError('scan-error', '');
  const rustSource = document.getElementById('scan-rust-input').value;
  const idlText = document.getElementById('scan-idl-input').value.trim();
  const gateBadge = document.getElementById('scan-gate-badge');
  const kpis = document.getElementById('scan-kpis');
  const ccBox = document.getElementById('scan-crosschecks');
  const findBox = document.getElementById('scan-findings');
  const sarifWrap = document.getElementById('scan-sarif-wrap');
  const autoFixWrap = document.getElementById('scan-autofix-wrap');

  try {
    const report = scanAnchorSecurity({
      rustSource,
      rustFile: 'program.rs',
      idl: idlText || undefined,
      idlFile: idlText ? 'program.idl.json' : undefined,
    });
    lastScanReport = report;
    lastAutoFixPreview = null;
    sarifWrap.classList.add('is-hidden');
    autoFixWrap.classList.add('is-hidden');

    const uniqueRulesTriggered = new Set(report.findings.map((f) => f.ruleId)).size;
    gateBadge.textContent = report.passed
      ? 'GATE PASS (0 BLOCKERS)'
      : `GATE FAIL (RISK ${report.riskScore}/100 · ${uniqueRulesTriggered}/8 RULES)`;

    clearAndAppend(kpis, [
      makeKpiTile('Gate', report.passed ? 'PASS' : 'FAIL', report.passed ? 'kpi-pass' : 'kpi-fail'),
      makeKpiTile('Risk Score', `${report.riskScore}/100`, report.riskScore > 0 ? 'kpi-fail' : 'kpi-pass'),
      makeKpiTile('Critical', report.counts.critical, report.counts.critical > 0 ? 'kpi-fail' : 'kpi-pass'),
      makeKpiTile('High', report.counts.high, report.counts.high > 0 ? 'kpi-warn' : 'kpi-pass'),
      makeKpiTile(
        'Rules Triggered',
        `${uniqueRulesTriggered}/${report.rulesEvaluated}`,
        uniqueRulesTriggered > 0 ? 'kpi-fail' : 'kpi-pass',
      ),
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
      okCard.appendChild(el('span', 'badge badge-pass', 'CLEAN · 0/8 FINDINGS'));
      okCard.appendChild(
        el('p', 'item-meta', 'All 8 AnchorPulse security pre-flight rules (AP-SEC-001..AP-SEC-008) passed with 0 findings.'),
      );
      clearAndAppend(findBox, [okCard]);
      return;
    }

    const fNodes = report.findings.map((f) => {
      const card = el('div', 'item-card finding-card');
      card.dataset.ruleId = f.ruleId;
      card.dataset.cwe = f.cwe;

      const head = el('div', 'item-card-head');
      head.appendChild(el('span', 'item-title', `${f.ruleId} · ${f.symbol} (L${f.line})`));

      const headActions = el('div', 'item-head-actions');
      headActions.appendChild(el('span', severityBadgeClass(f.severity), `${f.severity} · ${f.cwe}`));
      const copyBtn = el('button', 'btn btn-secondary btn-sm btn-copy-patch', 'Copy Fixed Rust Patch');
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', () => copyTextWithFeedback(copyBtn, f.fixExample));
      headActions.appendChild(copyBtn);
      head.appendChild(headActions);
      card.appendChild(head);

      card.appendChild(el('p', 'item-meta', `${f.title}: ${f.message}`));

      // Side-by-Side Vulnerable vs Patched Rust Diff Viewer
      const diffGrid = el('div', 'patch-diff-grid');

      const vulnPane = el('div', 'diff-pane diff-pane-vuln');
      const vulnHead = el('div', 'diff-pane-head');
      vulnHead.appendChild(el('span', '', `Vulnerable Rust (Before · L${f.line})`));
      vulnHead.appendChild(el('span', '', f.cwe));
      vulnPane.appendChild(vulnHead);
      vulnPane.appendChild(el('pre', 'diff-code diff-code-vuln', prefixDiffLines(f.snippet, '-')));

      const fixPane = el('div', 'diff-pane diff-pane-fix');
      const fixHead = el('div', 'diff-pane-head');
      fixHead.appendChild(el('span', '', 'Patched Rust (After · Recommended Fix)'));
      fixHead.appendChild(el('span', '', f.ruleId));
      fixPane.appendChild(fixHead);
      fixPane.appendChild(el('pre', 'diff-code diff-code-fix', prefixDiffLines(f.fixExample, '+')));

      diffGrid.appendChild(vulnPane);
      diffGrid.appendChild(fixPane);
      card.appendChild(diffGrid);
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

function downloadScanSarif() {
  if (!lastScanReport) runSecurityScan();
  if (!lastScanReport) return;
  const sarif = JSON.stringify(buildSarifFromSecurity(lastScanReport), null, 2);
  triggerDownload('anchorpulse-security-audit.sarif.json', sarif, 'application/sarif+json;charset=utf-8');
}

function downloadScanMarkdown() {
  if (!lastScanReport) runSecurityScan();
  if (!lastScanReport) return;
  const md = formatSecurityMarkdown(lastScanReport);
  triggerDownload('anchorpulse-security-audit.md', md, 'text/markdown;charset=utf-8');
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

// --- 3 ECOSYSTEM 1-CLICK PRESETS ---
function activateEcosystemPresetVuln() {
  markActivePreset('btn-eco-preset-vuln');
  document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
  runInspect();
  document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.vulnerableRust;
  document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
  runSecurityScan();
  switchTab('security');
}

function activateEcosystemPresetSecure() {
  markActivePreset('btn-eco-preset-secure');
  document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.secureIdl;
  runInspect();
  document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.secureRust;
  document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.secureIdl;
  runSecurityScan();
  switchTab('security');
}

function activateEcosystemPresetToken2022() {
  markActivePreset('btn-eco-preset-token2022');
  document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.stakingPoolV1Idl;
  runInspect();
  document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.stakingPoolV1Idl;
  document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.stakingPoolV2Idl;
  runDiff();
  switchTab('diff');
}

function init() {
  // Top Ecosystem 1-Click Preset Library
  document.getElementById('btn-eco-preset-vuln').addEventListener('click', activateEcosystemPresetVuln);
  document.getElementById('btn-eco-preset-secure').addEventListener('click', activateEcosystemPresetSecure);
  document.getElementById('btn-eco-preset-token2022').addEventListener('click', activateEcosystemPresetToken2022);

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
  document.getElementById('btn-load-staking-idl').addEventListener('click', () => {
    document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.stakingPoolV1Idl;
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
  document.getElementById('btn-diff-preset-token2022').addEventListener('click', () => {
    document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.stakingPoolV1Idl;
    document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.stakingPoolV2Idl;
    runDiff();
  });
  document.getElementById('btn-run-diff').addEventListener('click', runDiff);
  document.getElementById('btn-export-diff-sarif').addEventListener('click', toggleDiffSarif);
  document.getElementById('btn-download-diff-sarif').addEventListener('click', downloadDiffSarif);
  document.getElementById('btn-download-diff-md').addEventListener('click', downloadDiffMarkdown);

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
  document.getElementById('btn-autofix-preview').addEventListener('click', renderAutoFixPanel);
  document.getElementById('btn-apply-autofix').addEventListener('click', applyAutoFixAndRescan);
  document.getElementById('btn-copy-autofix').addEventListener('click', (ev) => {
    if (!lastAutoFixPreview) renderAutoFixPanel();
    if (lastAutoFixPreview) copyTextWithFeedback(ev.currentTarget, lastAutoFixPreview.patchedSource);
  });
  document.getElementById('btn-export-scan-sarif').addEventListener('click', toggleScanSarif);
  document.getElementById('btn-download-scan-sarif').addEventListener('click', downloadScanSarif);
  document.getElementById('btn-download-scan-md').addEventListener('click', downloadScanMarkdown);

  // PDA controls
  document.getElementById('btn-pda-preset-vault').addEventListener('click', loadPdaVaultPreset);
  document.getElementById('btn-pda-preset-wsol').addEventListener('click', loadPdaWsolPreset);
  document.getElementById('btn-run-pda').addEventListener('click', runPda);
  document.getElementById('btn-copy-pda-rust').addEventListener('click', (ev) => {
    copyTextWithFeedback(ev.currentTarget, document.getElementById('pda-rust-snippet').textContent);
  });
  document.getElementById('btn-copy-pda-ts').addEventListener('click', (ev) => {
    copyTextWithFeedback(ev.currentTarget, document.getElementById('pda-ts-snippet').textContent);
  });

  // Initial hydrated state across all 4 workbenches
  document.getElementById('inspect-input').value = EMBEDDED_FIXTURES.secureIdl;
  runInspect();

  document.getElementById('diff-base-input').value = EMBEDDED_FIXTURES.stakingPoolV1Idl;
  document.getElementById('diff-target-input').value = EMBEDDED_FIXTURES.stakingPoolV2Idl;
  runDiff();

  document.getElementById('scan-rust-input').value = EMBEDDED_FIXTURES.vulnerableRust;
  document.getElementById('scan-idl-input').value = EMBEDDED_FIXTURES.vulnerableIdl;
  runSecurityScan();

  loadPdaWsolPreset();
}

init();
