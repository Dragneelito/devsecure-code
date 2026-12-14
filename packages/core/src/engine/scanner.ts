import { type GitignoreRule, isIgnoredByGitignore } from '../config/gitignore.js';
import {
  isLineSuppressed,
  isPathIgnored,
  resolveEffectiveRules,
} from '../config/projectConfig.js';
import type { Finding, RuleDefinition, ScanInput, ScanOptions } from '../domain/types.js';
import { calculateShannonEntropy, isLikelyPlaceholder, redactSecret } from './entropy.js';
import { DEFAULT_RULES } from './rules.js';

const DEFAULT_MAX_FILE_SIZE_BYTES = 1024 * 1024; // 1 MB
const MAX_SINGLE_LINE_CHARS = 2000;
const SKIPPED_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'Cargo.lock',
  'poetry.lock',
]);

function isNonThreatBundleExtension(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return (
    lower.endsWith('.min.js') ||
    lower.endsWith('.min.mjs') ||
    lower.endsWith('.min.css') ||
    lower.endsWith('.map')
  );
}

function isAlwaysSkippedAsset(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return lower.endsWith('.min.css') || lower.endsWith('.map');
}

function hasUltraLongMinifiedLines(content: string): boolean {
  // Inspect line lengths to detect minified single-line or ultra-wide generated bundles
  let start = 0;
  let checkedLines = 0;
  while (start < content.length && checkedLines < 30) {
    const nextNewline = content.indexOf('\n', start);
    const end = nextNewline === -1 ? content.length : nextNewline;
    if (end - start > MAX_SINGLE_LINE_CHARS) {
      return true;
    }
    if (nextNewline === -1) {
      break;
    }
    start = nextNewline + 1;
    checkedLines += 1;
  }

  return false;
}

/**
 * Builds an array of character offsets marking the start of each 1-based line.
 */
function buildLineOffsets(content: string): number[] {
  const offsets = [0];
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

function offsetToLineColumn(
  offsets: readonly number[],
  index: number
): { line: number; column: number; lineIndex: number; lineStart: number } {
  let low = 0;
  let high = offsets.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (offsets[mid] <= index) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIndex = Math.max(0, high);
  const lineStart = offsets[lineIndex];
  return {
    line: lineIndex + 1,
    column: index - lineStart + 1,
    lineIndex,
    lineStart,
  };
}

function getLineText(content: string, lineStart: number): string {
  const nextNewline = content.indexOf('\n', lineStart);
  const end = nextNewline === -1 ? content.length : nextNewline;
  return content.slice(lineStart, end).replace(/\r$/, '');
}

function isCommentOnlyLine(lineText: string): boolean {
  return /^\s*(?:\/\/|#|\/\*|\*|<!--)/.test(lineText);
}

function ruleAppliesToFile(rule: RuleDefinition, normalizedPath: string): boolean {
  if (rule.fileFilter && !rule.fileFilter.test(normalizedPath)) {
    return false;
  }
  if (rule.excludeFileFilter && rule.excludeFileFilter.test(normalizedPath)) {
    return false;
  }
  return true;
}

/**
 * Returns a skip reason if a file should not be scanned (binary, lockfile, ignored, or too large).
 */
export function shouldSkipContent(
  filePath: string,
  content: string,
  maxFileSizeBytes = DEFAULT_MAX_FILE_SIZE_BYTES,
  ignorePaths: readonly string[] = [],
  gitignoreRules: readonly GitignoreRule[] = []
): string | undefined {
  const baseName = filePath.split(/[\\/]/).pop() ?? filePath;
  if (SKIPPED_FILENAMES.has(baseName)) {
    return 'lockfile';
  }
  if (isIgnoredByGitignore(filePath, gitignoreRules)) {
    return 'gitignored';
  }
  if (isPathIgnored(filePath, ignorePaths)) {
    return 'ignored_by_config';
  }
  if (content.length > maxFileSizeBytes) {
    return 'exceeds_max_size';
  }
  if (content.includes('\u0000')) {
    return 'binary_content';
  }
  if (isAlwaysSkippedAsset(filePath)) {
    return 'minified_bundle';
  }
  return undefined;
}

/**
 * Scans a single in-memory document against the configured rule set.
 * Performs volatile in-memory matching only and redacts secret values in results.
 */
export function scanContent(
  input: ScanInput,
  rulesOrOptions: readonly RuleDefinition[] | ScanOptions = DEFAULT_RULES
): Finding[] {
  const { filePath, content } = input;
  if (!content) {
    return [];
  }

  const options: ScanOptions = Array.isArray(rulesOrOptions)
    ? { rules: rulesOrOptions }
    : (rulesOrOptions as ScanOptions);

  if (
    (options.gitignoreRules && isIgnoredByGitignore(filePath, options.gitignoreRules)) ||
    (options.config && isPathIgnored(filePath, options.config.ignorePaths)) ||
    isAlwaysSkippedAsset(filePath)
  ) {
    return [];
  }

  const isMinifiedJs = isNonThreatBundleExtension(filePath);
  const hasLongLines = hasUltraLongMinifiedLines(content);
  const normalizedPath = filePath.replaceAll('\\', '/');
  const baseRules = options.rules ?? DEFAULT_RULES;
  const effectiveRules = resolveEffectiveRules(baseRules, options.config, {
    allowThreatDisables: options.allowThreatDisables,
  });
  const lineOffsets = buildLineOffsets(content);
  const findings: Finding[] = [];
  const seenKeys = new Set<string>();
  const seenSecretLocations = new Set<string>();
  const seenThreatLocations = new Set<string>();

  for (const rule of effectiveRules) {
    // Keep threat (malware/obfuscation) checks active even on single-line or .min.js files
    if ((hasLongLines || isMinifiedJs) && rule.category !== 'threat') {
      continue;
    }
    if (!ruleAppliesToFile(rule, normalizedPath)) {
      continue;
    }

    const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`;
    const regex = new RegExp(rule.pattern.source, flags);

    let match: RegExpExecArray | null;
    while ((match = regex.exec(content)) !== null) {
      const fullMatch = match[0];
      if (!fullMatch) {
        regex.lastIndex += 1;
        continue;
      }

      const groupIdx = rule.secretGroupIndex ?? 0;
      const capturedValue = match[groupIdx] ?? fullMatch;
      const matchStart =
        groupIdx > 0 && match[groupIdx] !== undefined
          ? match.index + Math.max(0, fullMatch.lastIndexOf(capturedValue))
          : match.index;

      const { line, column, lineIndex, lineStart } = offsetToLineColumn(lineOffsets, matchStart);
      const lineText = getLineText(content, lineStart);

      if (rule.skipInComments && isCommentOnlyLine(lineText)) {
        continue;
      }

      const prevLineText = lineIndex > 0 ? getLineText(content, lineOffsets[lineIndex - 1]) : '';
      // Security boundary: inline comments must NEVER suppress threat/malware rules
      if (
        rule.category !== 'threat' &&
        (isLineSuppressed(lineText, rule.id) ||
          (isCommentOnlyLine(prevLineText) && isLineSuppressed(prevLineText, rule.id)))
      ) {
        continue;
      }

      if (rule.allowPlaceholderCheck && isLikelyPlaceholder(capturedValue, lineText)) {
        continue;
      }

      if (rule.customValidator && !rule.customValidator(capturedValue, lineText)) {
        continue;
      }

      let entropy: number | undefined;
      if (rule.minEntropy !== undefined || rule.category === 'secret') {
        entropy = calculateShannonEntropy(capturedValue);
        if (rule.minEntropy !== undefined && entropy < rule.minEntropy) {
          continue;
        }
      }

      const dedupKey = `${rule.id}:${line}:${column}`;
      const locKey = `${line}:${column}`;
      if (seenKeys.has(dedupKey)) {
        continue;
      }
      if (rule.category === 'secret' && seenSecretLocations.has(locKey)) {
        continue;
      }
      if (rule.category === 'vulnerability' && seenThreatLocations.has(locKey)) {
        continue;
      }
      seenKeys.add(dedupKey);
      if (rule.category === 'secret') {
        seenSecretLocations.add(locKey);
      }
      if (rule.category === 'threat') {
        seenThreatLocations.add(locKey);
      }

      const redacted =
        rule.category === 'secret' ? redactSecret(capturedValue) : capturedValue.slice(0, 60);
      const safeSnippet =
        rule.category === 'secret'
          ? lineText.replace(capturedValue, redacted).trim().slice(0, 140)
          : lineText.trim().slice(0, 140);

      const firstLineSpan = capturedValue.split(/\r?\n/, 1)[0]?.length ?? capturedValue.length;
      const endColumn = Math.min(lineText.length + 1, column + Math.max(1, firstLineSpan));

      findings.push({
        ruleId: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        filePath,
        line,
        column,
        endColumn,
        snippet: safeSnippet,
        redactedMatch: redacted,
        recommendation: rule.recommendation,
        ...(entropy !== undefined ? { entropy } : {}),
      });
    }
  }

  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}
