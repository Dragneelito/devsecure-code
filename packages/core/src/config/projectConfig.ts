import type {
  ConfigParseResult,
  FindingCategory,
  ProjectConfig,
  ReportBranding,
  RuleDefinition,
  Severity,
} from '../domain/types.js';

const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;
export const DEFAULT_ACCENT_COLOR = '#0f766e';

/**
 * Validates a 6-digit hex color string to prevent CSS injection in HTML reports.
 */
export function sanitizeHexColor(value: string | undefined, fallback = DEFAULT_ACCENT_COLOR): string {
  if (!value) {
    return fallback;
  }
  const trimmed = value.trim();
  return HEX_COLOR_PATTERN.test(trimmed) ? trimmed : fallback;
}

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low']);
const VALID_CATEGORIES = new Set<FindingCategory>(['secret', 'vulnerability']);

export const DEFAULT_PROJECT_CONFIG: ProjectConfig = {
  ignorePaths: [],
  disabledRules: [],
  failOnSeverity: 'high',
  customRules: [],
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toStringArray(value: unknown, fieldName: string, warnings: string[]): string[] {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    warnings.push(`"${fieldName}" must be an array of strings.`);
    return [];
  }
  return value.filter((item): item is string => {
    if (typeof item === 'string' && item.trim().length > 0) {
      return true;
    }
    warnings.push(`Ignored non-string or empty entry in "${fieldName}".`);
    return false;
  });
}

function parseCustomRules(rawRules: unknown, warnings: string[]): RuleDefinition[] {
  if (rawRules === undefined) {
    return [];
  }
  if (!Array.isArray(rawRules)) {
    warnings.push('"customRules" must be an array.');
    return [];
  }

  const parsed: RuleDefinition[] = [];
  for (let i = 0; i < rawRules.length; i += 1) {
    const entry = rawRules[i];
    if (!isRecord(entry)) {
      warnings.push(`customRules[${i}] must be an object.`);
      continue;
    }

    const id = typeof entry.id === 'string' ? entry.id.trim() : '';
    const title = typeof entry.title === 'string' ? entry.title.trim() : '';
    const patternStr = typeof entry.pattern === 'string' ? entry.pattern : '';
    if (!id || !title || !patternStr) {
      warnings.push(`customRules[${i}] requires non-empty "id", "title", and "pattern".`);
      continue;
    }

    const rawCategory = entry.category;
    const category: FindingCategory =
      typeof rawCategory === 'string' && VALID_CATEGORIES.has(rawCategory as FindingCategory)
        ? (rawCategory as FindingCategory)
        : 'vulnerability';

    const rawSeverity = entry.severity;
    const severity: Severity =
      typeof rawSeverity === 'string' && VALID_SEVERITIES.has(rawSeverity as Severity)
        ? (rawSeverity as Severity)
        : 'medium';

    const rawFlags = typeof entry.flags === 'string' ? entry.flags : 'g';
    const flags = rawFlags.includes('g') ? rawFlags : `${rawFlags}g`;

    let pattern: RegExp;
    try {
      pattern = new RegExp(patternStr, flags);
    } catch {
      warnings.push(`customRules[${i}] ("${id}") has an invalid regular expression.`);
      continue;
    }

    const minEntropy =
      typeof entry.minEntropy === 'number' && Number.isFinite(entry.minEntropy)
        ? entry.minEntropy
        : undefined;

    parsed.push({
      id,
      title,
      category,
      severity,
      description:
        typeof entry.description === 'string' ? entry.description : `Custom project rule ${id}`,
      recommendation:
        typeof entry.recommendation === 'string'
          ? entry.recommendation
          : 'Review this custom project rule finding before delivery.',
      pattern,
      ...(minEntropy !== undefined ? { minEntropy } : {}),
      allowPlaceholderCheck: category === 'secret',
    });
  }

  return parsed;
}

function readOptionalString(
  obj: Record<string, unknown>,
  key: string,
  warnings: string[]
): string | undefined {
  const val = obj[key];
  if (val === undefined) {
    return undefined;
  }
  if (typeof val !== 'string') {
    warnings.push(`report.${key} must be a string.`);
    return undefined;
  }
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseReportBranding(rawReport: unknown, warnings: string[]): ReportBranding | undefined {
  if (rawReport === undefined) {
    return undefined;
  }
  if (!isRecord(rawReport)) {
    warnings.push('"report" must be an object.');
    return undefined;
  }

  let accentColor: string | undefined;
  const rawColor = readOptionalString(rawReport, 'accentColor', warnings);
  if (rawColor !== undefined) {
    if (HEX_COLOR_PATTERN.test(rawColor)) {
      accentColor = rawColor;
    } else {
      warnings.push('report.accentColor must be a 6-digit hex color like #0f766e.');
    }
  }

  let hideCleanFilesInManifest: boolean | undefined;
  if (rawReport.hideCleanFilesInManifest !== undefined) {
    if (typeof rawReport.hideCleanFilesInManifest === 'boolean') {
      hideCleanFilesInManifest = rawReport.hideCleanFilesInManifest;
    } else {
      warnings.push('report.hideCleanFilesInManifest must be a boolean.');
    }
  }

  const branding: ReportBranding = {
    ...(readOptionalString(rawReport, 'auditorName', warnings)
      ? { auditorName: readOptionalString(rawReport, 'auditorName', warnings) }
      : {}),
    ...(readOptionalString(rawReport, 'auditorCompany', warnings)
      ? { auditorCompany: readOptionalString(rawReport, 'auditorCompany', warnings) }
      : {}),
    ...(readOptionalString(rawReport, 'auditorContact', warnings)
      ? { auditorContact: readOptionalString(rawReport, 'auditorContact', warnings) }
      : {}),
    ...(readOptionalString(rawReport, 'clientName', warnings)
      ? { clientName: readOptionalString(rawReport, 'clientName', warnings) }
      : {}),
    ...(readOptionalString(rawReport, 'projectLabel', warnings)
      ? { projectLabel: readOptionalString(rawReport, 'projectLabel', warnings) }
      : {}),
    ...(readOptionalString(rawReport, 'deliveryNotes', warnings)
      ? { deliveryNotes: readOptionalString(rawReport, 'deliveryNotes', warnings) }
      : {}),
    ...(accentColor ? { accentColor } : {}),
    ...(hideCleanFilesInManifest !== undefined ? { hideCleanFilesInManifest } : {}),
  };

  return Object.keys(branding).length > 0 ? branding : undefined;
}

/**
 * Parses a JSON `.secrules` / `.secrules.json` file safely without throwing.
 */
export function parseProjectConfig(rawJson: string): ConfigParseResult {
  const warnings: string[] = [];
  let raw: unknown;

  try {
    raw = JSON.parse(rawJson);
  } catch {
    return {
      config: DEFAULT_PROJECT_CONFIG,
      warnings: ['Invalid JSON in .secrules configuration; using defaults.'],
    };
  }

  if (!isRecord(raw)) {
    return {
      config: DEFAULT_PROJECT_CONFIG,
      warnings: ['.secrules root must be a JSON object; using defaults.'],
    };
  }

  const ignorePaths = toStringArray(raw.ignorePaths, 'ignorePaths', warnings);
  const disabledRules = toStringArray(raw.disabledRules, 'disabledRules', warnings);

  let failOnSeverity: Severity = DEFAULT_PROJECT_CONFIG.failOnSeverity;
  if (raw.failOnSeverity !== undefined) {
    if (
      typeof raw.failOnSeverity === 'string' &&
      VALID_SEVERITIES.has(raw.failOnSeverity as Severity)
    ) {
      failOnSeverity = raw.failOnSeverity as Severity;
    } else {
      warnings.push('"failOnSeverity" must be one of critical, high, medium, low.');
    }
  }

  const customRules = parseCustomRules(raw.customRules, warnings);
  const report = parseReportBranding(raw.report, warnings);

  return {
    config: {
      ignorePaths,
      disabledRules,
      failOnSeverity,
      customRules,
      ...(report ? { report } : {}),
    },
    warnings,
  };
}

function globToRegex(glob: string): RegExp {
  const normalized = glob.trim().replaceAll('\\', '/').replace(/^\.\//, '');
  let regexStr = '^';
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    const next = normalized[i + 1];
    if (ch === '*' && next === '*') {
      const after = normalized[i + 2];
      if (after === '/') {
        regexStr += '(?:.*/)?';
        i += 2;
      } else {
        regexStr += '.*';
        i += 1;
      }
    } else if (ch === '*') {
      regexStr += '[^/]*';
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  if (normalized.endsWith('/')) {
    regexStr += '.*';
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

/**
 * Checks whether a workspace-relative path matches any configured ignore glob.
 */
export function isPathIgnored(filePath: string, ignorePaths: readonly string[]): boolean {
  if (ignorePaths.length === 0) {
    return false;
  }
  const normalizedPath = filePath.replaceAll('\\', '/').replace(/^\.\//, '');
  return ignorePaths.some((pattern) => {
    const clean = pattern.trim();
    if (!clean) {
      return false;
    }
    return globToRegex(clean).test(normalizedPath);
  });
}

/**
 * Checks whether a line has an inline comment `devsecure-ignore` directive (global or rule-specific).
 */
export function isLineSuppressed(lineText: string, ruleId: string): boolean {
  const match = /(?:\/\/|#|\/\*|<!--)\s*devsecure-ignore(?:\s+([A-Z0-9_,-]+))?/i.exec(lineText);
  if (!match) {
    return false;
  }
  const targetRules = match[1];
  if (!targetRules) {
    return true;
  }
  const allowed = targetRules
    .split(',')
    .map((id) => id.trim().toUpperCase())
    .filter(Boolean);
  return allowed.includes(ruleId.toUpperCase());
}

/**
 * Merges base rules with project custom rules while filtering out disabled rule IDs.
 */
export function resolveEffectiveRules(
  baseRules: readonly RuleDefinition[],
  config?: ProjectConfig,
  options?: { allowThreatDisables?: boolean }
): readonly RuleDefinition[] {
  if (!config) {
    return baseRules;
  }
  const allowThreatDisables = options?.allowThreatDisables ?? true;
  const disabled = new Set(config.disabledRules.map((id) => id.trim().toUpperCase()));
  return [...baseRules, ...config.customRules].filter((rule) => {
    if (!allowThreatDisables && rule.category === 'threat') {
      return true;
    }
    return !disabled.has(rule.id.toUpperCase());
  });
}
