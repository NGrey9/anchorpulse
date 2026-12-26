import type {
  DiffSeverity,
  IdlDiffReport,
  SarifLog,
  SecurityScanReport,
  Severity,
} from './types.ts';

const SARIF_SCHEMA =
  'https://json.schemastore.org/sarif-2.1.0.json';

function mapSecLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

function mapDiffLevel(severity: DiffSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'BREAKING') return 'error';
  if (severity === 'WARN') return 'warning';
  return 'note';
}

export function securityReportToSarif(report: SecurityScanReport): SarifLog {
  const ruleMap = new Map<
    string,
    SarifLog['runs'][number]['tool']['driver']['rules'][number]
  >();

  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.remediation },
        help: { text: `${f.remediation}\n\nRecommended Fix:\n${f.fixExample}` },
        defaultConfiguration: { level: mapSecLevel(f.severity) },
        properties: {
          severity: f.severity,
          tags: ['solana', 'anchor', 'security', f.cwe],
        },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AnchorPulse',
            version: '1.1.0',
            informationUri: 'https://github.com/NGrey9/anchorpulse',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: mapSecLevel(f.severity),
          message: { text: `[${f.severity}] ${f.message} (${f.remediation})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.replace(/\\/g, '/') },
                region: {
                  startLine: Math.max(1, f.line),
                  startColumn: Math.max(1, f.column),
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function diffReportToSarif(report: IdlDiffReport, targetUri = 'target/idl/program.json'): SarifLog {
  const ruleMap = new Map<
    string,
    SarifLog['runs'][number]['tool']['driver']['rules'][number]
  >();

  for (const c of report.changes) {
    if (!ruleMap.has(c.ruleId)) {
      ruleMap.set(c.ruleId, {
        id: c.ruleId,
        name: `IDL Diff ${c.category}`,
        shortDescription: { text: `Anchor IDL ${c.category} compatibility check` },
        fullDescription: { text: c.remediation },
        help: { text: c.remediation },
        defaultConfiguration: { level: mapDiffLevel(c.severity) },
        properties: {
          severity: c.severity,
          tags: ['solana', 'anchor', 'idl-diff', c.category],
        },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AnchorPulse',
            version: '1.1.0',
            informationUri: 'https://github.com/NGrey9/anchorpulse',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.changes.map((c) => ({
          ruleId: c.ruleId,
          level: mapDiffLevel(c.severity),
          message: { text: `[${c.severity}] ${c.path}: ${c.message} (${c.remediation})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: targetUri.replace(/\\/g, '/') },
                region: {
                  startLine: 1,
                  startColumn: 1,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}
