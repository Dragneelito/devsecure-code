import type { Finding } from '../domain/types.js';

export interface NpmDependencyRef {
  readonly name: string;
  readonly versionSpec: string;
  readonly exactVersion?: string;
  readonly section: 'dependencies' | 'devDependencies' | 'optionalDependencies';
  readonly line: number;
}

const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const DEP_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

function parseLockfileVersions(lockfileContent?: string): Map<string, string> {
  const versions = new Map<string, string>();
  if (!lockfileContent) {
    return versions;
  }

  try {
    const parsed = JSON.parse(lockfileContent) as Record<string, unknown>;
    if (typeof parsed.packages === 'object' && parsed.packages !== null) {
      for (const [pkgPath, meta] of Object.entries(parsed.packages as Record<string, unknown>)) {
        if (!pkgPath.startsWith('node_modules/') || typeof meta !== 'object' || meta === null) {
          continue;
        }
        const pkgName = pkgPath.slice('node_modules/'.length);
        // Only record top-level node_modules packages to avoid nested duplicates overriding
        if (pkgName.includes('node_modules/')) {
          continue;
        }
        const ver = (meta as Record<string, unknown>).version;
        if (typeof ver === 'string') {
          versions.set(pkgName, ver);
        }
      }
    }

    if (
      versions.size === 0 &&
      typeof parsed.dependencies === 'object' &&
      parsed.dependencies !== null
    ) {
      for (const [pkgName, meta] of Object.entries(
        parsed.dependencies as Record<string, unknown>
      )) {
        if (typeof meta === 'object' && meta !== null) {
          const ver = (meta as Record<string, unknown>).version;
          if (typeof ver === 'string') {
            versions.set(pkgName, ver);
          }
        }
      }
    }
  } catch {
    // Ignore malformed lockfiles cleanly.
  }

  return versions;
}

function findPackageLine(lines: readonly string[], pkgName: string): number {
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const keyPattern = new RegExp(`^\\s*"${escaped}"\\s*:`);
  const exactIdx = lines.findIndex((line) => keyPattern.test(line));
  if (exactIdx >= 0) {
    return exactIdx + 1;
  }
  const needle = `"${pkgName}"`;
  const idx = lines.findIndex((line) => line.includes(needle));
  return idx >= 0 ? idx + 1 : 1;
}

/**
 * Extracts npm dependencies from `package.json` and resolves exact versions from `package-lock.json` when available.
 */
export function extractNpmDependencies(
  packageJsonContent: string,
  lockfileContent?: string
): NpmDependencyRef[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(packageJsonContent);
  } catch {
    return [];
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return [];
  }

  const root = parsed as Record<string, unknown>;
  const lockVersions = parseLockfileVersions(lockfileContent);
  const lines = packageJsonContent.split(/\r?\n/);
  const refs: NpmDependencyRef[] = [];
  const seen = new Set<string>();

  for (const section of DEP_SECTIONS) {
    const block = root[section];
    if (typeof block !== 'object' || block === null || Array.isArray(block)) {
      continue;
    }
    for (const [name, rawSpec] of Object.entries(block as Record<string, unknown>)) {
      if (typeof rawSpec !== 'string' || seen.has(name)) {
        continue;
      }
      seen.add(name);
      const versionSpec = rawSpec.trim();
      const exactVersion =
        lockVersions.get(name) ?? (EXACT_SEMVER.test(versionSpec) ? versionSpec : undefined);

      refs.push({
        name,
        versionSpec,
        ...(exactVersion ? { exactVersion } : {}),
        section,
        line: findPackageLine(lines, name),
      });
    }
  }

  return refs;
}

/**
 * Audits an installed `node_modules/<pkg>/package.json` offline for automatic install lifecycle scripts.
 */
export function inspectInstalledPackageLifecycle(
  packageJsonContent: string,
  filePath: string
): Finding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(packageJsonContent);
  } catch {
    return [];
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return [];
  }

  const pkg = parsed as Record<string, unknown>;
  const pkgName = typeof pkg.name === 'string' ? pkg.name : filePath;
  const scripts = pkg.scripts;
  if (typeof scripts !== 'object' || scripts === null || Array.isArray(scripts)) {
    return [];
  }

  const lines = packageJsonContent.split(/\r?\n/);
  const findings: Finding[] = [];
  const hookKeys = ['preinstall', 'install', 'postinstall'] as const;

  for (const hook of hookKeys) {
    const cmd = (scripts as Record<string, unknown>)[hook];
    if (typeof cmd !== 'string' || cmd.trim().length === 0) {
      continue;
    }

    const lineIdx = lines.findIndex((l) => l.includes(`"${hook}"`));
    const line = lineIdx >= 0 ? lineIdx + 1 : 1;
    const isHighRisk =
      /\b(?:curl|wget|powershell|pwsh|irm|iwr|iex|mshta|certutil|rundll32|node\s+-e|python[23]?\s+-c)\b|(?:bash|sh)\s+-c\b|https?:\/\/|base64|atob|Buffer\.from|eval\(/i.test(
        cmd
      );
    const isKnownBuildHook =
      /^(?:node-gyp\s+rebuild|prebuild-install|husky(?:\s+install)?|node\s+install\.js)$/i.test(
        cmd.trim()
      );

    findings.push({
      ruleId: 'THREAT-NODE-MODULES-INSTALL-HOOK',
      title: `Installed package "${pkgName}" declares ${hook} script`,
      category: 'threat',
      severity: isHighRisk ? 'critical' : isKnownBuildHook ? 'medium' : 'high',
      filePath,
      line,
      column: 1,
      endColumn: Math.max(2, (lines[line - 1]?.length ?? 1) + 1),
      snippet: `${hook}: "${cmd.slice(0, 100)}"`,
      redactedMatch: `${pkgName} (${hook})`,
      recommendation:
        'Review this dependency script before running npm install without --ignore-scripts or executing project scripts.',
    });
  }

  return findings;
}
