import type { Finding } from '../domain/types.js';
import type { NpmDependencyRef } from './packageManifest.js';

const OSV_BATCH_ENDPOINT = 'https://api.osv.dev/v1/querybatch';
const OSV_BATCH_LIMIT = 100;
const DEFAULT_TIMEOUT_MS = 8000;

export type FetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface OsvQueryResult {
  readonly findings: readonly Finding[];
  readonly queriedCount: number;
  readonly error?: string;
}

interface OsvVulnRef {
  readonly id?: string;
}

interface OsvBatchResponse {
  readonly results?: readonly { readonly vulns?: readonly OsvVulnRef[] }[];
}

/**
 * Queries Google's OSV.dev batch API using ONLY package names (and exact lockfile versions when known).
 * Source code, file paths, and environment secrets are never transmitted.
 */
export async function queryOsvDependencies(
  dependencies: readonly NpmDependencyRef[],
  packageJsonPath: string,
  options?: { fetchFn?: FetchLike; timeoutMs?: number }
): Promise<OsvQueryResult> {
  if (dependencies.length === 0) {
    return { findings: [], queriedCount: 0 };
  }

  const fetchFn: FetchLike | undefined = options?.fetchFn ?? (globalThis.fetch as FetchLike | undefined);
  if (!fetchFn) {
    return { findings: [], queriedCount: 0, error: 'Fetch API unavailable in runtime.' };
  }

  const findings: Finding[] = [];
  let queriedCount = 0;

  for (let offset = 0; offset < dependencies.length; offset += OSV_BATCH_LIMIT) {
    const batch = dependencies.slice(offset, offset + OSV_BATCH_LIMIT);
    const payload = {
      queries: batch.map((dep) => ({
        package: { name: dep.name, ecosystem: 'npm' },
        ...(dep.exactVersion ? { version: dep.exactVersion } : {}),
      })),
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options?.timeoutMs ?? DEFAULT_TIMEOUT_MS);

    try {
      const response = await fetchFn(OSV_BATCH_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!response.ok) {
        return {
          findings,
          queriedCount,
          error: `OSV.dev returned HTTP ${response.status}.`,
        };
      }

      const data = (await response.json()) as OsvBatchResponse;
      const results: readonly { readonly vulns?: readonly OsvVulnRef[] }[] = Array.isArray(
        data.results
      )
        ? data.results
        : [];
      queriedCount += batch.length;

      for (let i = 0; i < batch.length; i += 1) {
        const dep = batch[i];
        const vulns: readonly OsvVulnRef[] = results[i]?.vulns ?? [];
        if (vulns.length === 0) {
          continue;
        }

        const ids = vulns
          .map((v) => v.id)
          .filter((id): id is string => typeof id === 'string' && id.length > 0);
        if (ids.length === 0) {
          continue;
        }

        const malIds = ids.filter((id) => id.startsWith('MAL-'));
        const isMalware = malIds.length > 0;
        const shownIds = (isMalware ? malIds : ids).slice(0, 3).join(', ');

        findings.push({
          ruleId: isMalware ? 'THREAT-OSV-MALWARE' : 'VULN-OSV-ADVISORY',
          title: isMalware
            ? `Known malicious npm package "${dep.name}" (${shownIds})`
            : `Package "${dep.name}" has ${ids.length} OSV advisory(ies) (${shownIds})`,
          category: isMalware ? 'threat' : 'vulnerability',
          severity: isMalware ? 'critical' : 'high',
          filePath: packageJsonPath,
          line: dep.line,
          column: 1,
          endColumn: dep.name.length + 3,
          snippet: `"${dep.name}": "${dep.versionSpec}"`,
          redactedMatch: `${dep.name}@${dep.exactVersion ?? dep.versionSpec} (${shownIds})`,
          recommendation: isMalware
            ? `REMOVE "${dep.name}" immediately and DO NOT run npm install or any scripts in this project. Verify advisories at osv.dev.`
            : `Review advisory ${shownIds} at osv.dev and upgrade "${dep.name}" to a patched version.`,
        });
      }
    } catch (err) {
      clearTimeout(timer);
      return {
        findings,
        queriedCount,
        error: err instanceof Error ? err.message : 'OSV.dev request failed.',
      };
    }
  }

  return { findings, queriedCount };
}
