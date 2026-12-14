export type {
  CategoryCounts,
  ConfigParseResult,
  CustomRuleInput,
  FileAuditDigest,
  Finding,
  FindingCategory,
  ProjectConfig,
  ReportBranding,
  ReportCoverageMeta,
  ReportGovernanceMeta,
  RuleDefinition,
  ScanInput,
  ScanOptions,
  ScanReport,
  ScanSummary,
  Severity,
  SeverityCounts,
} from './domain/types.js';
export {
  type GitignoreRule,
  isIgnoredByGitignore,
  parseGitignore,
} from './config/gitignore.js';
export {
  DEFAULT_ACCENT_COLOR,
  DEFAULT_PROJECT_CONFIG,
  isLineSuppressed,
  isPathIgnored,
  parseProjectConfig,
  resolveEffectiveRules,
  sanitizeHexColor,
} from './config/projectConfig.js';
export {
  calculateShannonEntropy,
  isLikelyPlaceholder,
  redactSecret,
} from './engine/entropy.js';
export { decodeJwtPayloadUnsafe, isSupabaseServiceRoleJwt } from './engine/jwtInspector.js';
export { DEFAULT_RULES } from './engine/rules.js';
export { scanContent, shouldSkipContent } from './engine/scanner.js';
export { THREAT_RULES } from './engine/threatRules.js';
export { sha256Hex } from './report/crypto.js';
export { formatReportAsHtml, formatReportAsMarkdown } from './report/formatters.js';
export { generateScanReport, type ReportContext } from './report/reportBuilder.js';
export {
  type FetchLike,
  type OsvQueryResult,
  queryOsvDependencies,
} from './supplyChain/osvClient.js';
export {
  type NpmDependencyRef,
  extractNpmDependencies,
  inspectInstalledPackageLifecycle,
} from './supplyChain/packageManifest.js';
