const textDecoder = new TextDecoder('utf-8', { fatal: false });

function decodeBase64Url(segment: string): string | undefined {
  try {
    const padded = segment.replaceAll('-', '+').replaceAll('_', '/');
    const padLen = (4 - (padded.length % 4)) % 4;
    const base64 = padded + '='.repeat(padLen);
    const binary = globalThis.atob(base64);
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    return textDecoder.decode(bytes);
  } catch {
    return undefined;
  }
}

/**
 * Decodes the JSON payload of a JWT token without verifying its signature.
 * Used locally in memory to distinguish high-privilege tokens (e.g. Supabase service_role).
 */
export function decodeJwtPayloadUnsafe(token: string): Record<string, unknown> | undefined {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return undefined;
  }
  const decoded = decodeBase64Url(parts[1]);
  if (!decoded) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Returns true when a JWT payload identifies a Supabase service_role privileged key.
 */
export function isSupabaseServiceRoleJwt(token: string): boolean {
  const payload = decodeJwtPayloadUnsafe(token);
  if (!payload) {
    return false;
  }
  const isSupabaseIssuer =
    payload.iss === 'supabase' ||
    typeof payload.ref === 'string';
  return isSupabaseIssuer && payload.role === 'service_role';
}
