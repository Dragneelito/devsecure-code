import * as vscode from 'vscode';

const HASH_COMMENT_LANGUAGES = new Set([
  'python',
  'shellscript',
  'yaml',
  'toml',
  'ruby',
  'perl',
  'powershell',
  'dockerfile',
  'dotenv',
]);

const COMMENTLESS_LANGUAGES = new Set(['json', 'jsonc']);

function getCommentPrefix(languageId: string): string {
  if (HASH_COMMENT_LANGUAGES.has(languageId)) {
    return '#';
  }
  return '//';
}

/**
 * Provides Quick Fixes for DevSecure secret & vulnerability diagnostics.
 * Intentionally refuses to auto-suppress malware/attack (`[MALWARE / ATTACK]`) diagnostics.
 */
export class DevSecureCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  public provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const devSecureDiagnostics = context.diagnostics.filter((d) => d.source === 'DevSecure');
    if (devSecureDiagnostics.length === 0) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];
    const supportsInlineComments = !COMMENTLESS_LANGUAGES.has(document.languageId);
    const prefix = getCommentPrefix(document.languageId);

    for (const diagnostic of devSecureDiagnostics) {
      if (diagnostic.message.startsWith('[MALWARE / ATTACK]')) {
        continue;
      }

      const ruleId = typeof diagnostic.code === 'string' ? diagnostic.code : undefined;
      if (!ruleId) {
        continue;
      }

      if (supportsInlineComments) {
        const lineIndex = diagnostic.range.start.line;
        const line = document.lineAt(lineIndex);
        if (!line.text.includes('devsecure-ignore')) {
          const inlineAction = new vscode.CodeAction(
            `DevSecure: Ignore ${ruleId} on this line`,
            vscode.CodeActionKind.QuickFix
          );
          inlineAction.diagnostics = [diagnostic];
          const edit = new vscode.WorkspaceEdit();
          const suffix = line.text.trimEnd().length === 0 ? '' : ' ';
          edit.insert(
            document.uri,
            line.range.end,
            `${suffix}${prefix} devsecure-ignore ${ruleId}`
          );
          inlineAction.edit = edit;
          actions.push(inlineAction);
        }
      }

      if (vscode.workspace.isTrusted) {
        const disableAction = new vscode.CodeAction(
          `DevSecure: Disable ${ruleId} in .secrules`,
          vscode.CodeActionKind.QuickFix
        );
        disableAction.diagnostics = [diagnostic];
        disableAction.command = {
          command: 'devsecure.disableRule',
          title: `Disable ${ruleId} in .secrules`,
          arguments: [ruleId],
        };
        actions.push(disableAction);

        const relPath = vscode.workspace.asRelativePath(document.uri, false).replace(/\\/g, '/');
        if (relPath && !relPath.startsWith('..')) {
          const ignoreFileAction = new vscode.CodeAction(
            `DevSecure: Ignore file "${relPath}" in .secrules`,
            vscode.CodeActionKind.QuickFix
          );
          ignoreFileAction.diagnostics = [diagnostic];
          ignoreFileAction.command = {
            command: 'devsecure.ignorePath',
            title: `Ignore ${relPath} in .secrules`,
            arguments: [relPath],
          };
          actions.push(ignoreFileAction);

          const lastSlash = relPath.lastIndexOf('/');
          if (lastSlash > 0) {
            const folderGlob = `${relPath.slice(0, lastSlash)}/**`;
            const ignoreFolderAction = new vscode.CodeAction(
              `DevSecure: Ignore folder "${folderGlob}" in .secrules`,
              vscode.CodeActionKind.QuickFix
            );
            ignoreFolderAction.diagnostics = [diagnostic];
            ignoreFolderAction.command = {
              command: 'devsecure.ignorePath',
              title: `Ignore ${folderGlob} in .secrules`,
              arguments: [folderGlob],
            };
            actions.push(ignoreFolderAction);
          }
        }
      }
    }

    return actions;
  }
}
