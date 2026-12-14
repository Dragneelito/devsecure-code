export interface GitignoreRule {
  readonly negated: boolean;
  readonly dirOnly: boolean;
  readonly regex: RegExp;
}

function escapeRegexChar(ch: string): string {
  return '\\^$.|+()[]{}'.includes(ch) ? `\\${ch}` : ch;
}

function compileGitignorePattern(rawPattern: string): GitignoreRule | undefined {
  let pattern = rawPattern.trim();
  if (!pattern || pattern.startsWith('#')) {
    return undefined;
  }

  let negated = false;
  if (pattern.startsWith('!')) {
    negated = true;
    pattern = pattern.slice(1).trim();
    if (!pattern) {
      return undefined;
    }
  }

  // Handle escaped leading # or !
  if (pattern.startsWith('\\#') || pattern.startsWith('\\!')) {
    pattern = pattern.slice(1);
  }

  let dirOnly = false;
  if (pattern.endsWith('/')) {
    dirOnly = true;
    pattern = pattern.slice(0, -1);
    if (!pattern) {
      return undefined;
    }
  }

  const anchored = pattern.startsWith('/') || pattern.includes('/');
  if (pattern.startsWith('/')) {
    pattern = pattern.slice(1);
  }

  let regexBody = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    const next = pattern[i + 1];
    if (ch === '*' && next === '*') {
      const after = pattern[i + 2];
      if (after === '/') {
        regexBody += '(?:.*/)?';
        i += 2;
      } else {
        regexBody += '.*';
        i += 1;
      }
    } else if (ch === '*') {
      regexBody += '[^/]*';
    } else if (ch === '?') {
      regexBody += '[^/]';
    } else {
      regexBody += escapeRegexChar(ch);
    }
  }

  const prefix = anchored ? '^' : '(?:^|.*/)';
  const suffix = dirOnly ? '/.*' : '(?:/.*|$)';
  return {
    negated,
    dirOnly,
    regex: new RegExp(`${prefix}${regexBody}${suffix}`),
  };
}

/**
 * Parses a `.gitignore` file into ordered rules supporting comments, negation (`!`), and directory patterns.
 */
export function parseGitignore(content: string): GitignoreRule[] {
  const rules: GitignoreRule[] = [];
  for (const line of content.split(/\r?\n/)) {
    const rule = compileGitignorePattern(line);
    if (rule) {
      rules.push(rule);
    }
  }
  return rules;
}

/**
 * Evaluates a workspace-relative path against parsed `.gitignore` rules (last matching rule wins).
 */
export function isIgnoredByGitignore(
  filePath: string,
  rules: readonly GitignoreRule[]
): boolean {
  if (rules.length === 0) {
    return false;
  }
  const normalized = filePath.replaceAll('\\', '/').replace(/^\.\//, '');
  let ignored = false;

  for (const rule of rules) {
    if (rule.regex.test(normalized)) {
      ignored = !rule.negated;
    }
  }

  return ignored;
}
