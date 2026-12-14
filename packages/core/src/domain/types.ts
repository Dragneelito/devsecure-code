import type { GitignoreRule } from '../config/gitignore.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type FindingCategory = 'threat' | 'secret' | 'vulnerability';

export interface RuleDefinition {
  readonly id: string;
  readonly title: string;
  readonly category: FindingCategory;
  readonly severity: Severity;
  readonly description: string;
  readonly recommendation: string;
  readonly pattern: RegExp;
  /** Group index in the regex match that holds the sensitive value (defaults to 0). */
  readonly secretGroupIndex?: number;
  /** Minimum Shannon entropy required on the captured value to trigger a finding. */
  readonly minEntropy?: number;
  /** Skip matches that look like placeholders, examples, or dummy test strings. */
  readonly allowPlaceholderCheck?: boolean;
  /** Optional predicate restricting this rule to matching relative file paths. */
  readonly fileFilter?: RegExp;
  /** Optional predicate excluding matching relative file paths from this rule. */
  readonly excludeFileFilter?: RegExp;
  /** Skip matches found on comment-only lines (recommended for code vulnerabilities). */
  readonly skipInComments?: boolean;
  /** Optional domain validator to refine matches and suppress false positives. */
  readonly customValidator?: (capturedValue: string, lineText: string) => boolean;
}

export interface Finding {
  readonly ruleId: string;
  readonly title: string;
  readonly category: FindingCategory;
  readonly severity: Severity;
  readonly filePath: string;
  /** 1-based line number. */
  readonly line: number;
  /** 1-based start column. */
  readonly column: number;
  /** 1-based exclusive end column on the start line. */
  readonly endColumn: number;
  /** Redacted preview of the matched line so raw secrets are never persisted. */
  readonly snippet: string;
  /** Redacted representation of the matched token or expression. */
  readonly redactedMatch: string;
  readonly recommendation: string;
  readonly entropy?: number;
}

export interface ScanInput {
  readonly filePath: string;
  readonly content: string;
}

export interface ScanOptions {
  readonly rules?: readonly RuleDefinition[];
  readonly maxFileSizeBytes?: number;
  readonly config?: ProjectConfig;
  readonly gitignoreRules?: readonly GitignoreRule[];
  /** When false, project .secrules cannot disable threat (malware) rules. */
  readonly allowThreatDisables?: boolean;
}

export interface CustomRuleInput {
  readonly id: string;
  readonly title: string;
  readonly category?: FindingCategory;
  readonly severity?: Severity;
  readonly description?: string;
  readonly recommendation?: string;
  readonly pattern: string;
  readonly flags?: string;
  readonly minEntropy?: number;
}

export interface ReportBranding {
  readonly auditorName?: string;
  readonly auditorCompany?: string;
  readonly auditorContact?: string;
  readonly clientName?: string;
  readonly projectLabel?: string;
  readonly deliveryNotes?: string;
  readonly accentColor?: string;
  readonly hideCleanFilesInManifest?: boolean;
}

export interface ProjectConfig {
  readonly ignorePaths: readonly string[];
  readonly disabledRules: readonly string[];
  readonly failOnSeverity: Severity;
  readonly customRules: readonly RuleDefinition[];
  readonly report?: ReportBranding;
}

export interface ConfigParseResult {
  readonly config: ProjectConfig;
  readonly warnings: readonly string[];
}

export interface SeverityCounts {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
}

export interface CategoryCounts {
  readonly threat: number;
  readonly secret: number;
  readonly vulnerability: number;
}

export interface ScanSummary {
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly totalFindings: number;
  readonly bySeverity: SeverityCounts;
  readonly byCategory?: CategoryCounts;
}

export interface FileAuditDigest {
  readonly filePath: string;
  readonly sha256: string;
  readonly findingsCount: number;
}

export interface ReportGovernanceMeta {
  readonly failOnSeverity: Severity;
  readonly disabledRules: readonly string[];
  readonly customRulesCount: number;
  readonly ignorePathsCount: number;
}

export interface ReportCoverageMeta {
  readonly activeRulesCount: number;
  readonly threatRulesCount: number;
  readonly secretRulesCount: number;
  readonly vulnerabilityRulesCount: number;
}

export interface ScanReport {
  readonly toolName: string;
  readonly version: string;
  readonly generatedAt: string;
  readonly workspaceName: string;
  readonly gitCommit?: string;
  readonly passed: boolean;
  readonly branding?: ReportBranding;
  readonly coverage?: ReportCoverageMeta;
  readonly governance?: ReportGovernanceMeta;
  readonly summary: ScanSummary;
  readonly findings: readonly Finding[];
  readonly auditedFiles: readonly FileAuditDigest[];
  /** SHA-256 over the canonical report payload for tamper detection. */
  readonly integrityHash: string;
}
