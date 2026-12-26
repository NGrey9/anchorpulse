export type IdlSpecFormat = 'anchor-v0.30+' | 'anchor-legacy';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type DiffSeverity = 'CRITICAL' | 'BREAKING' | 'WARN' | 'NON_BREAKING';

export interface NormalizedPdaSeed {
  kind: 'const' | 'account' | 'arg';
  value?: number[];
  utf8Hint?: string;
  path?: string;
  account?: string;
}

export interface NormalizedPda {
  seeds: NormalizedPdaSeed[];
  program?: NormalizedPdaSeed;
}

export interface NormalizedInstructionAccount {
  name: string;
  writable: boolean;
  signer: boolean;
  optional: boolean;
  isInit: boolean;
  address?: string;
  pda?: NormalizedPda;
  relations: string[];
  docs: string[];
  groupPath?: string;
}

export interface NormalizedField {
  name: string;
  type: string;
  rawType: unknown;
  fixedBytes: number | null;
}

export interface NormalizedInstruction {
  name: string;
  canonicalName: string;
  discriminatorPreimage: string;
  declaredDiscriminator: number[] | null;
  expectedDiscriminator: number[];
  discriminatorHex: string;
  expectedDiscriminatorHex: string;
  discriminatorValid: boolean;
  accounts: NormalizedInstructionAccount[];
  args: NormalizedField[];
  docs: string[];
}

export interface BorshLayoutEntry {
  name: string;
  type: string;
  offset: number | null;
  bytes: number | null;
}

export interface NormalizedAccountDef {
  name: string;
  discriminatorPreimage: string;
  declaredDiscriminator: number[] | null;
  expectedDiscriminator: number[];
  discriminatorHex: string;
  expectedDiscriminatorHex: string;
  discriminatorValid: boolean;
  fields: NormalizedField[];
  layoutOffsets: BorshLayoutEntry[];
  estimatedBytes: number | null;
  rentExemptLamports: number | null;
  rentExemptSol: string | null;
  hasDynamicFields: boolean;
}

export interface NormalizedTypeDef {
  name: string;
  kind: 'struct' | 'enum' | 'alias' | 'unknown';
  fields: NormalizedField[];
  variants: string[];
}

export interface NormalizedErrorDef {
  code: number;
  name: string;
  msg: string;
}

export interface NormalizedEventDef {
  name: string;
  declaredDiscriminator: number[] | null;
  expectedDiscriminator: number[];
  discriminatorValid: boolean;
  fields: NormalizedField[];
}

export interface NormalizedIdl {
  format: IdlSpecFormat;
  specVersion: string;
  name: string;
  version: string;
  address: string | null;
  description: string;
  instructions: NormalizedInstruction[];
  accounts: NormalizedAccountDef[];
  types: NormalizedTypeDef[];
  errors: NormalizedErrorDef[];
  events: NormalizedEventDef[];
  diagnostics: Array<{
    code: string;
    severity: Severity;
    message: string;
  }>;
  summary: {
    instructionCount: number;
    accountTypeCount: number;
    customTypeCount: number;
    errorCount: number;
    eventCount: number;
    signerAccountRefs: number;
    pdaAccountRefs: number;
    discriminatorMismatches: number;
  };
}

export interface DiffChange {
  ruleId: string;
  severity: DiffSeverity;
  category:
    | 'program'
    | 'instruction'
    | 'discriminator'
    | 'account'
    | 'arg'
    | 'layout'
    | 'pda'
    | 'error'
    | 'event';
  path: string;
  message: string;
  before?: unknown;
  after?: unknown;
  remediation: string;
}

export interface IdlDiffReport {
  baseProgram: { name: string; version: string; format: IdlSpecFormat; address: string | null };
  targetProgram: { name: string; version: string; format: IdlSpecFormat; address: string | null };
  hasBreakingChanges: boolean;
  hasSecurityRegressions: boolean;
  counts: {
    critical: number;
    breaking: number;
    warn: number;
    nonBreaking: number;
    total: number;
  };
  changes: DiffChange[];
}

export interface SecurityFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  cwe: string;
  source: 'rust' | 'idl' | 'cross-check';
  file: string;
  line: number;
  column: number;
  symbol: string;
  snippet: string;
  message: string;
  remediation: string;
  fixExample: string;
}

export interface SecurityScanReport {
  targetFile: string;
  idlFile: string | null;
  passed: boolean;
  riskScore: number;
  rulesEvaluated: number;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  findings: SecurityFinding[];
  crossChecks: Array<{
    check: string;
    status: 'PASS' | 'WARN' | 'FAIL';
    detail: string;
  }>;
}

export interface AutoFixPatchItem {
  ruleId: string;
  cwe: string;
  line: number;
  symbol: string;
  before: string;
  after: string;
}

export interface AutoFixPreview {
  originalSource: string;
  patchedSource: string;
  appliedRuleIds: string[];
  changedLines: number;
  patchItems: AutoFixPatchItem[];
}

export interface PdaSeedInput {
  kind: 'utf8' | 'hex' | 'pubkey' | 'u8' | 'u16le' | 'u32le' | 'u64le' | 'bytes';
  value: string | number | number[];
  label?: string;
}

export interface PdaBlueprintResult {
  programId: string;
  pdaAddress: string;
  canonicalBump: number;
  attemptsChecked: number;
  onCurveBumpsSkipped: number[];
  seeds: Array<{
    index: number;
    kind: PdaSeedInput['kind'];
    label: string;
    byteLength: number;
    hex: string;
    rustExpr: string;
    tsExpr: string;
  }>;
  anchorConstraintSnippet: string;
  typescriptSnippet: string;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            severity: string;
            tags: string[];
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: {
            startLine: number;
            startColumn: number;
          };
        };
      }>;
    }>;
  }>;
}
