import {
  type GitignoreRule,
  type ScanInput,
  isIgnoredByGitignore,
  parseGitignore,
  shouldSkipContent,
} from '@devsecure/core';
import * as vscode from 'vscode';

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });

const EXCLUDE_GLOB =
  '**/{node_modules,.git,dist,build,out,.next,.nuxt,.svelte-kit,.turbo,.vercel,.cache,coverage,target,vendor,playwright-report,test-results}/**';
const MAX_FILES_PER_SCAN = 2000;

export interface CollectedWorkspace {
  readonly files: ScanInput[];
  readonly urisByPath: Map<string, vscode.Uri>;
  readonly skippedCount: number;
}

/**
 * Checks whether a relative path is a critical execution config that must always be scanned
 * (even when `.vscode/` is listed in `.gitignore` or nested inside a zip subfolder).
 */
export function isCriticalExecutionPath(relativePath: string): boolean {
  const normalized = relativePath.replaceAll('\\', '/');
  return /(?:^|\/)\.vscode\/tasks\.json$/i.test(normalized) || /(?:^|\/)package\.json$/i.test(normalized);
}

/**
 * Checks whether a document URI should be analyzed in real time.
 */
export function isScannableUri(uri: vscode.Uri): boolean {
  if (uri.scheme !== 'file' && uri.scheme !== 'untitled') {
    return false;
  }
  const normalized = uri.path.replaceAll('\\', '/');
  return !/\/(?:node_modules|\.git|dist|build|out|\.next|\.nuxt|\.turbo|coverage|playwright-report|test-results)\//.test(
    normalized
  );
}

/**
 * Loads `.gitignore` rules from the workspace root if present and enabled.
 */
export async function loadWorkspaceGitignore(
  folder: vscode.WorkspaceFolder | undefined
): Promise<GitignoreRule[]> {
  if (!folder) {
    return [];
  }
  const respect = vscode.workspace
    .getConfiguration('devsecure')
    .get<boolean>('respectGitignore', true);
  if (!respect) {
    return [];
  }

  try {
    const gitignoreUri = vscode.Uri.joinPath(folder.uri, '.gitignore');
    const bytes = await vscode.workspace.fs.readFile(gitignoreUri);
    return parseGitignore(utf8Decoder.decode(bytes));
  } catch {
    return [];
  }
}

/**
 * Reads scannable workspace files into volatile memory via VS Code's filesystem API.
 * Always includes critical execution files (.vscode/tasks.json, package.json) even if nested or gitignored.
 */
export async function collectWorkspaceFiles(
  _folder: vscode.WorkspaceFolder,
  ignorePaths: readonly string[] = [],
  gitignoreRules: readonly GitignoreRule[] = []
): Promise<CollectedWorkspace> {
  const [generalUris, taskUris, pkgUris] = await Promise.all([
    vscode.workspace.findFiles('**/*', EXCLUDE_GLOB, MAX_FILES_PER_SCAN),
    vscode.workspace.findFiles('**/.vscode/tasks.json', '**/node_modules/**', 50),
    vscode.workspace.findFiles('**/package.json', '**/node_modules/**', 200),
  ]);

  const files: ScanInput[] = [];
  const urisByPath = new Map<string, vscode.Uri>();
  const seenPaths = new Set<string>();
  let skippedCount = 0;

  for (const uri of [...taskUris, ...pkgUris, ...generalUris]) {
    const relativePath = vscode.workspace.asRelativePath(uri, false).replaceAll('\\', '/');
    if (seenPaths.has(relativePath)) {
      continue;
    }
    seenPaths.add(relativePath);

    const forceInclude = isCriticalExecutionPath(relativePath);
    if (!forceInclude && isIgnoredByGitignore(relativePath, gitignoreRules)) {
      skippedCount += 1;
      continue;
    }

    const bytes = await vscode.workspace.fs.readFile(uri);
    const content = utf8Decoder.decode(bytes);

    if (
      shouldSkipContent(
        relativePath,
        content,
        undefined,
        forceInclude ? [] : ignorePaths,
        forceInclude ? [] : gitignoreRules
      )
    ) {
      skippedCount += 1;
      continue;
    }

    files.push({ filePath: relativePath, content });
    urisByPath.set(relativePath, uri);
  }

  return { files, urisByPath, skippedCount };
}

/**
 * Reads root `package.json` and optional `package-lock.json` safely in memory.
 */
export async function readRootPackageManifests(folder: vscode.WorkspaceFolder): Promise<{
  packageJson?: string;
  lockfileJson?: string;
}> {
  let packageJson: string | undefined;
  let lockfileJson: string | undefined;

  try {
    const pkgBytes = await vscode.workspace.fs.readFile(
      vscode.Uri.joinPath(folder.uri, 'package.json')
    );
    packageJson = utf8Decoder.decode(pkgBytes);
  } catch {
    return {};
  }

  try {
    const lockBytes = await vscode.workspace.fs.readFile(
      vscode.Uri.joinPath(folder.uri, 'package-lock.json')
    );
    lockfileJson = utf8Decoder.decode(lockBytes);
  } catch {
    // package-lock.json is optional.
  }

  return { packageJson, lockfileJson };
}

/**
 * Collects top-level installed `node_modules` package.json files without spawning external commands.
 */
export async function collectNodeModulesManifests(): Promise<
  Array<{ filePath: string; content: string; uri: vscode.Uri }>
> {
  const [unscoped, scoped] = await Promise.all([
    vscode.workspace.findFiles('node_modules/*/package.json', '**/node_modules/**/node_modules/**', 1500),
    vscode.workspace.findFiles('node_modules/@*/*/package.json', '**/node_modules/**/node_modules/**', 1500),
  ]);

  const results: Array<{ filePath: string; content: string; uri: vscode.Uri }> = [];
  for (const uri of [...unscoped, ...scoped]) {
    const relativePath = vscode.workspace.asRelativePath(uri, false).replaceAll('\\', '/');
    const bytes = await vscode.workspace.fs.readFile(uri);
    results.push({
      filePath: relativePath,
      content: utf8Decoder.decode(bytes),
      uri,
    });
  }
  return results;
}

/**
 * Reads the current short Git commit hash directly from `.git/HEAD` without spawning child processes.
 * Safe in Restricted Mode / untrusted workspaces.
 */
export async function readGitHeadCommit(folderUri: vscode.Uri): Promise<string | undefined> {
  try {
    const headBytes = await vscode.workspace.fs.readFile(vscode.Uri.joinPath(folderUri, '.git', 'HEAD'));
    const headText = utf8Decoder.decode(headBytes).trim();
    if (/^[0-9a-f]{7,40}$/i.test(headText)) {
      return headText.slice(0, 7);
    }
    if (headText.startsWith('ref:')) {
      const refPath = headText.slice(4).trim().split('/').filter(Boolean);
      const refBytes = await vscode.workspace.fs.readFile(
        vscode.Uri.joinPath(folderUri, '.git', ...refPath)
      );
      const commit = utf8Decoder.decode(refBytes).trim();
      return /^[0-9a-f]{7,40}$/i.test(commit) ? commit.slice(0, 7) : undefined;
    }
    return undefined;
  } catch {
    return undefined;
  }
}
