const encoder = new TextEncoder();

/**
 * Computes a lowercase hex SHA-256 digest using Web Standard SubtleCrypto.
 * Keeps @devsecure/core portable across Node.js and Browser runtimes.
 */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = encoder.encode(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}
