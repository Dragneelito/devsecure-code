import {
  DEFAULT_PROJECT_CONFIG,
  type ProjectConfig,
  type Severity,
  parseProjectConfig,
} from '@devsecure/core';
import * as vscode from 'vscode';

const CONFIG_CANDIDATES = ['.secrules', '.secrules.json'] as const;
const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf8Encoder = new TextEncoder();

export interface LoadedWorkspaceConfig {
  readonly config: ProjectConfig;
  readonly sourceUri?: vscode.Uri;
  readonly warnings: readonly string[];
}

function createEmptyConfigObject(): Record<string, unknown> {
  return {
    ignorePaths: [],
    disabledRules: [],
    failOnSeverity: 'high',
    customRules: [],
  };
}

/**
 * Loads `.secrules` or `.secrules.json` from the workspace root if present.
 */
export async function loadWorkspaceConfig(
  folder: vscode.WorkspaceFolder | undefined
): Promise<LoadedWorkspaceConfig> {
  if (!folder) {
    return { config: DEFAULT_PROJECT_CONFIG, warnings: [] };
  }

  for (const filename of CONFIG_CANDIDATES) {
    const candidateUri = vscode.Uri.joinPath(folder.uri, filename);
    try {
      const bytes = await vscode.workspace.fs.readFile(candidateUri);
      const raw = utf8Decoder.decode(bytes);
      const parsed = parseProjectConfig(raw);
      return {
        config: parsed.config,
        sourceUri: candidateUri,
        warnings: parsed.warnings,
      };
    } catch {
      // Candidate file does not exist; try next candidate.
    }
  }

  return { config: DEFAULT_PROJECT_CONFIG, warnings: [] };
}

async function updateWorkspaceConfigJson(
  folder: vscode.WorkspaceFolder,
  updater: (jsonObj: Record<string, unknown>) => void
): Promise<vscode.Uri> {
  const loaded = await loadWorkspaceConfig(folder);
  const targetUri = loaded.sourceUri ?? vscode.Uri.joinPath(folder.uri, '.secrules');

  let jsonObj: Record<string, unknown> = createEmptyConfigObject();

  if (loaded.sourceUri) {
    try {
      const bytes = await vscode.workspace.fs.readFile(loaded.sourceUri);
      const parsed = JSON.parse(utf8Decoder.decode(bytes)) as unknown;
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        jsonObj = parsed as Record<string, unknown>;
      }
    } catch {
      // Fallback to starter structure if existing file was malformed.
    }
  }

  updater(jsonObj);

  await vscode.workspace.fs.writeFile(
    targetUri,
    utf8Encoder.encode(`${JSON.stringify(jsonObj, null, 2)}\n`)
  );
  return targetUri;
}

/**
 * Adds a rule ID to `disabledRules` in `.secrules` (or `.secrules.json`), creating `.secrules` if needed.
 */
export async function disableRuleInWorkspaceConfig(
  folder: vscode.WorkspaceFolder,
  ruleId: string
): Promise<vscode.Uri> {
  return updateWorkspaceConfigJson(folder, (jsonObj) => {
    const existing = Array.isArray(jsonObj.disabledRules)
      ? jsonObj.disabledRules.filter((item): item is string => typeof item === 'string')
      : [];
    if (!existing.includes(ruleId)) {
      existing.push(ruleId);
    }
    jsonObj.disabledRules = existing;
  });
}

/**
 * Replaces `disabledRules` in `.secrules` (or `.secrules.json`), creating `.secrules` if needed.
 */
export async function setDisabledRulesInWorkspaceConfig(
  folder: vscode.WorkspaceFolder,
  disabledRules: readonly string[]
): Promise<vscode.Uri> {
  return updateWorkspaceConfigJson(folder, (jsonObj) => {
    jsonObj.disabledRules = Array.from(new Set(disabledRules)).sort();
  });
}

/**
 * Adds a path or glob pattern to `ignorePaths` in `.secrules`, creating `.secrules` if needed.
 */
export async function addIgnorePathInWorkspaceConfig(
  folder: vscode.WorkspaceFolder,
  globPattern: string
): Promise<vscode.Uri> {
  const normalized = globPattern.trim().replace(/\\/g, '/');
  return updateWorkspaceConfigJson(folder, (jsonObj) => {
    const existing = Array.isArray(jsonObj.ignorePaths)
      ? jsonObj.ignorePaths.filter((item): item is string => typeof item === 'string')
      : [];
    if (normalized && !existing.includes(normalized)) {
      existing.push(normalized);
    }
    jsonObj.ignorePaths = existing;
  });
}

/**
 * Removes a path or glob pattern from `ignorePaths` in `.secrules`.
 */
export async function removeIgnorePathInWorkspaceConfig(
  folder: vscode.WorkspaceFolder,
  globPattern: string
): Promise<vscode.Uri> {
  return updateWorkspaceConfigJson(folder, (jsonObj) => {
    const existing = Array.isArray(jsonObj.ignorePaths)
      ? jsonObj.ignorePaths.filter((item): item is string => typeof item === 'string')
      : [];
    jsonObj.ignorePaths = existing.filter((item) => item !== globPattern);
  });
}

/**
 * Updates `failOnSeverity` in `.secrules`.
 */
export async function setFailOnSeverityInWorkspaceConfig(
  folder: vscode.WorkspaceFolder,
  severity: Severity
): Promise<vscode.Uri> {
  return updateWorkspaceConfigJson(folder, (jsonObj) => {
    jsonObj.failOnSeverity = severity;
  });
}

/**
 * Creates a starter `.secrules` configuration file if none exists.
 * Starts with empty `ignorePaths` so no folder is silently bypassed by default.
 */
export async function createStarterConfig(
  folder: vscode.WorkspaceFolder
): Promise<{ uri: vscode.Uri; created: boolean }> {
  const loaded = await loadWorkspaceConfig(folder);
  if (loaded.sourceUri) {
    return { uri: loaded.sourceUri, created: false };
  }

  const targetUri = vscode.Uri.joinPath(folder.uri, '.secrules');
  await vscode.workspace.fs.writeFile(
    targetUri,
    utf8Encoder.encode(`${JSON.stringify(createEmptyConfigObject(), null, 2)}\n`)
  );
  return { uri: targetUri, created: true };
}
