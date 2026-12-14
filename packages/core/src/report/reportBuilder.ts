import {
  DEFAULT_PROJECT_CONFIG,
  resolveEffectiveRules,
  sanitizeHexColor,
} from '../config/projectConfig.js';
import type {
  CategoryCounts,
  FileAuditDigest,
  Finding,
  FindingCategory,
  ReportBranding,
  ReportCoverageMeta,
  ReportGovernanceMeta,
  ScanInput,
  ScanOptions,
  ScanReport,
  Severity,
} from '../domain/types.js';
import { DEFAULT_RULES } from '../engine/rules.js';
import { scanContent, shouldSkipContent } from '../engine/scanner.js';
import { sha256Hex } from './crypto.js';

export interface ReportContext {
  readonly workspaceName: string;
  readonly version?: string;
  readonly gitCommit?: string;
  readonly generatedAt?: string;
  readonly branding?: ReportBranding;
  readonly extraFindings?: readonly Finding[];
  readonly options?: ScanOptions;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const CATEGORY_ORDER: Record<FindingCategory, number> = {
  threat: 0,
  secret: 1,
  vulnerability: 2,
};

function passesThreshold(
  bySeverity: Record<Severity, number>,
  failOnSeverity: Severity
): boolean {
  const thresholdRank = SEVERITY_ORDER[failOnSeverity];
  for (const [severity, count] of Object.entries(bySeverity) as [Severity, number][]) {
    if (count > 0 && SEVERITY_ORDER[severity] <= thresholdRank) {
      return false;
    }
  }
  return true;
}

function mergeBranding(
  projectBranding?: ReportBranding,
  runtimeBranding?: ReportBranding
): ReportBranding | undefined {
  const merged: ReportBranding = {
    ...projectBranding,
    ...runtimeBranding,
  };
  const cleaned: ReportBranding = {
    ...(merged.auditorName?.trim() ? { auditorName: merged.auditorName.trim() } : {}),
    ...(merged.auditorCompany?.trim() ? { auditorCompany: merged.auditorCompany.trim() } : {}),
    ...(merged.auditorContact?.trim() ? { auditorContact: merged.auditorContact.trim() } : {}),
    ...(merged.clientName?.trim() ? { clientName: merged.clientName.trim() } : {}),
    ...(merged.projectLabel?.trim() ? { projectLabel: merged.projectLabel.trim() } : {}),
    ...(merged.deliveryNotes?.trim() ? { deliveryNotes: merged.deliveryNotes.trim() } : {}),
    ...(merged.accentColor ? { accentColor: sanitizeHexColor(merged.accentColor) } : {}),
    ...(merged.hideCleanFilesInManifest !== undefined
      ? { hideCleanFilesInManifest: merged.hideCleanFilesInManifest }
      : {}),
  };
  return Object.keys(cleaned).length > 0 ? cleaned : undefined;
}

/**
 * Scans all provided workspace files in memory and builds a tamper-evident ScanReport.
 */
export async function generateScanReport(
  files: readonly ScanInput[],
  context: ReportContext
): Promise<ScanReport> {
  const config = context.options?.config ?? DEFAULT_PROJECT_CONFIG;
  const gitignoreRules = context.options?.gitignoreRules ?? [];
  const allowThreatDisables = context.options?.allowThreatDisables ?? true;
  const maxFileSizeBytes = context.options?.maxFileSizeBytes;
  const baseRules = context.options?.rules ?? DEFAULT_RULES;
  const effectiveRules = resolveEffectiveRules(baseRules, config, { allowThreatDisables });

  let filesScanned = 0;
  let filesSkipped = 0;
  const allFindings: Finding[] = [];
  const auditedFiles: FileAuditDigest[] = [];

  const sortedFiles = [...files].sort((a, b) => a.filePath.localeCompare(b.filePath));

  for (const file of sortedFiles) {
    const skipReason = shouldSkipContent(
      file.filePath,
      file.content,
      maxFileSizeBytes,
      config.ignorePaths,
      gitignoreRules
    );
    if (skipReason) {
      filesSkipped += 1;
      continue;
    }

    filesScanned += 1;
    const findings = scanContent(file, {
      rules: baseRules,
      config,
      gitignoreRules,
      allowThreatDisables,
    });
    allFindings.push(...findings);

    const sha256 = await sha256Hex(file.content);
    auditedFiles.push({
      filePath: file.filePath,
      sha256,
      findingsCount: findings.length,
    });
  }

  if (context.extraFindings && context.extraFindings.length > 0) {
    allFindings.push(...context.extraFindings);
  }

  allFindings.sort(
    (a, b) =>
      CATEGORY_ORDER[a.category] - CATEGORY_ORDER[b.category] ||
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.filePath.localeCompare(b.filePath) ||
      a.line - b.line
  );

  const bySeverity = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  const byCategory: { threat: number; secret: number; vulnerability: number } = {
    threat: 0,
    secret: 0,
    vulnerability: 0,
  };

  for (const finding of allFindings) {
    bySeverity[finding.severity] += 1;
    byCategory[finding.category] += 1;
  }

  const governance: ReportGovernanceMeta = {
    failOnSeverity: config.failOnSeverity,
    disabledRules: [...config.disabledRules],
    customRulesCount: config.customRules.length,
    ignorePathsCount: config.ignorePaths.length,
  };

  const coverage: ReportCoverageMeta = {
    activeRulesCount: effectiveRules.length,
    threatRulesCount: effectiveRules.filter((r) => r.category === 'threat').length,
    secretRulesCount: effectiveRules.filter((r) => r.category === 'secret').length,
    vulnerabilityRulesCount: effectiveRules.filter((r) => r.category === 'vulnerability').length,
  };

  const branding = mergeBranding(config.report, context.branding);
  const categorySummary: CategoryCounts = byCategory;

  const basePayload = {
    toolName: 'DevSecure Code',
    version: context.version ?? '0.1.0',
    generatedAt: context.generatedAt ?? new Date().toISOString(),
    workspaceName: context.workspaceName,
    ...(context.gitCommit ? { gitCommit: context.gitCommit } : {}),
    passed: byCategory.threat === 0 && passesThreshold(bySeverity, config.failOnSeverity),
    ...(branding ? { branding } : {}),
    coverage,
    governance,
    summary: {
      filesScanned,
      filesSkipped,
      totalFindings: allFindings.length,
      bySeverity,
      byCategory: categorySummary,
    },
    findings: allFindings,
    auditedFiles,
  };

  const integrityHash = await sha256Hex(JSON.stringify(basePayload));

  return {
    ...basePayload,
    integrityHash,
  };
}
