const PLACEHOLDER_TOKENS = [
  'example',
  'placeholder',
  'changeme',
  'change_me',
  'your_api_key',
  'your-api-key',
  'your_secret',
  'your_token',
  'insert_here',
  'replace_me',
  'dummy',
  'fake',
  'sample',
  'not_a_secret',
];

/**
 * Computes Shannon entropy (bits per character) for a given string.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }

  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Number(entropy.toFixed(3));
}

/**
 * Redacts a matched secret or sensitive value while retaining minimal context.
 */
export function redactSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) {
    return '***';
  }
  if (trimmed.length <= 14) {
    return `${trimmed.slice(0, 2)}****${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

/**
 * Heuristic check to filter out obvious placeholder values and mock strings.
 */
export function isLikelyPlaceholder(value: string, lineText: string): boolean {
  const lowerValue = value.toLowerCase();
  const lowerLine = lineText.toLowerCase();

  if (PLACEHOLDER_TOKENS.some((token) => lowerValue.includes(token))) {
    return true;
  }

  // Repeated single character (e.g., "xxxxxxxxxxxx" or "000000000000")
  if (/^(.)\1{5,}$/.test(value)) {
    return true;
  }

  // Readable test/fixture slugs (e.g., "valid-token-123", "test_secret_key_01")
  if (
    /^[a-z0-9]+(?:[-_][a-z0-9]+)+$/i.test(value) &&
    (/(?:^|[-_])(?:valid|invalid|test|mock|demo|dummy|fake|sample|fixture)(?:[-_]|$)/i.test(value) ||
      (/^[a-z0-9-_]+$/.test(value) && /[-_]\d{1,4}$/.test(value)))
  ) {
    return true;
  }

  // Common inline documentation hints
  if (
    lowerLine.includes('example:') ||
    lowerLine.includes('e.g.') ||
    lowerLine.includes('<your_') ||
    lowerLine.includes('${')
  ) {
    return true;
  }

  return false;
}
