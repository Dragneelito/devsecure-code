import {
  DEFAULT_PROJECT_CONFIG,
  DEFAULT_RULES,
  type Finding,
  type GitignoreRule,
  type ProjectConfig,
  type Severity,
  extractNpmDependencies,
  formatReportAsHtml,
  formatReportAsMarkdown,
  generateScanReport,
  inspectInstalledPackageLifecycle,
  isIgnoredByGitignore,
  isPathIgnored,
  queryOsvDependencies,
  scanContent,
  shouldSkipContent,
} from '@devsecure/core';
import * as vscode from 'vscode';
import { DevSecureCodeActionProvider } from './codeActions.js';
import {
  addIgnorePathInWorkspaceConfig,
  createStarterConfig,
  disableRuleInWorkspaceConfig,
  loadWorkspaceConfig,
  removeIgnorePathInWorkspaceConfig,
  setDisabledRulesInWorkspaceConfig,
  setFailOnSeverityInWorkspaceConfig,
} from './configLoader.js';
import { toVsCodeDiagnostics } from './diagnosticsMapper.js';
import { promptBrandingOverrides, resolveReportBranding } from './reportBranding.js';
import {
  collectNodeModulesManifests,
  collectWorkspaceFiles,
  isCriticalExecutionPath,
  isScannableUri,
  loadWorkspaceGitignore,
  readGitHeadCommit,
  readRootPackageManifests,
} from './workspaceScanner.js';

const DEBOUNCE_MS = 250;
const STARTUP_MODAL_TOP_ITEMS = 5;

type StartupAlertMode = 'modalOnCriticalOrHigh' | 'notification' | 'none';

interface WorkspaceScanSummary {
  readonly filesScanned: number;
  readonly allFindings: Finding[];
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection('devsecure');
  const outputChannel = vscode.window.createOutputChannel('DevSecure Code');
  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'devsecure.openMenu';
  statusBarItem.tooltip = 'DevSecure Code — Click for security actions & audit report';

  const pendingTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const osvDiagnosticsByUri = new Map<string, vscode.Diagnostic[]>();
  let activeConfig: ProjectConfig = DEFAULT_PROJECT_CONFIG;
  let activeGitignoreRules: GitignoreRule[] = [];

  const allowThreatDisables = (): boolean => vscode.workspace.isTrusted;

  const updateStatusBar = (): void => {
    let total = 0;
    let threats = 0;
    diagnosticCollection.forEach((_uri, diagnostics) => {
      total += diagnostics.length;
      for (const diag of diagnostics) {
        if (diag.message.startsWith('[MALWARE / ATTACK]')) {
          threats += 1;
        }
      }
    });

    if (threats > 0) {
      statusBarItem.text = `$(alert) DevSecure: ${threats} THREAT${threats === 1 ? '' : 'S'}`;
      statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (total === 0) {
      statusBarItem.text = '$(shield) DevSecure: Clean';
      statusBarItem.backgroundColor = undefined;
    } else {
      statusBarItem.text = `$(warning) DevSecure: ${total} issue${total === 1 ? '' : 's'}`;
      statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    }
    statusBarItem.show();
  };

  const setLocalDiagnostics = (uri: vscode.Uri, localFindings: readonly Finding[]): void => {
    const localDiags = toVsCodeDiagnostics(localFindings);
    const osvDiags = osvDiagnosticsByUri.get(uri.toString()) ?? [];
    diagnosticCollection.set(uri, [...localDiags, ...osvDiags]);
  };

  const scanDocument = (document: vscode.TextDocument): void => {
    if (!isScannableUri(document.uri)) {
      return;
    }
    const relativePath = vscode.workspace.asRelativePath(document.uri, false).replaceAll('\\', '/');
    const content = document.getText();
    const isCriticalEntry = isCriticalExecutionPath(relativePath);

    if (
      !isCriticalEntry &&
      (isIgnoredByGitignore(relativePath, activeGitignoreRules) ||
        isPathIgnored(relativePath, activeConfig.ignorePaths) ||
        shouldSkipContent(
          relativePath,
          content,
          undefined,
          activeConfig.ignorePaths,
          activeGitignoreRules
        ))
    ) {
      const osvDiags = osvDiagnosticsByUri.get(document.uri.toString()) ?? [];
      if (osvDiags.length > 0) {
        diagnosticCollection.set(document.uri, osvDiags);
      } else {
        diagnosticCollection.delete(document.uri);
      }
      updateStatusBar();
      return;
    }

    const findings = scanContent(
      { filePath: relativePath, content },
      isCriticalEntry
        ? { config: activeConfig, allowThreatDisables: allowThreatDisables() }
        : {
            config: activeConfig,
            gitignoreRules: activeGitignoreRules,
            allowThreatDisables: allowThreatDisables(),
          }
    );
    setLocalDiagnostics(document.uri, findings);
    updateStatusBar();
  };

  const rescanOpenDocuments = (): void => {
    for (const doc of vscode.workspace.textDocuments) {
      scanDocument(doc);
    }
    updateStatusBar();
  };

  const reloadConfig = async (): Promise<void> => {
    const folder = vscode.workspace.workspaceFolders?.[0];
    const [loaded, gitignoreRules] = await Promise.all([
      loadWorkspaceConfig(folder),
      loadWorkspaceGitignore(folder),
    ]);
    activeConfig = loaded.config;
    activeGitignoreRules = gitignoreRules;

    if (!allowThreatDisables()) {
      const blockedThreatDisables = activeConfig.disabledRules.filter((id) =>
        id.trim().toUpperCase().startsWith('THREAT-')
      );
      if (blockedThreatDisables.length > 0) {
        outputChannel.appendLine(
          `[security] Ignored untrusted .secrules attempt to disable malware rules: ${blockedThreatDisables.join(', ')}`
        );
      }
    }

    if (loaded.warnings.length > 0) {
      for (const warning of loaded.warnings) {
        outputChannel.appendLine(`[config] ${warning}`);
      }
    }
    rescanOpenDocuments();
  };

  const runOnlineOsvCheck = async (
    folder: vscode.WorkspaceFolder,
    silentIfClean: boolean
  ): Promise<Finding[]> => {
    const { packageJson, lockfileJson } = await readRootPackageManifests(folder);
    if (!packageJson) {
      if (!silentIfClean) {
        void vscode.window.showInformationMessage('DevSecure: No root package.json found.');
      }
      return [];
    }

    const deps = extractNpmDependencies(packageJson, lockfileJson);
    if (deps.length === 0) {
      if (!silentIfClean) {
        void vscode.window.showInformationMessage(
          'DevSecure: No npm dependencies listed in package.json.'
        );
      }
      return [];
    }

    const result = await queryOsvDependencies(deps, 'package.json');
    if (result.error) {
      outputChannel.appendLine(`[osv.dev] ${result.error}`);
      if (!silentIfClean) {
        void vscode.window.showWarningMessage(`DevSecure (OSV.dev): ${result.error}`);
      }
      return [...result.findings];
    }

    const pkgUri = vscode.Uri.joinPath(folder.uri, 'package.json');
    osvDiagnosticsByUri.clear();
    if (result.findings.length > 0) {
      osvDiagnosticsByUri.set(pkgUri.toString(), toVsCodeDiagnostics(result.findings));
    } else if (!silentIfClean) {
      void vscode.window.showInformationMessage(
        `DevSecure (OSV.dev): Checked ${result.queriedCount} npm package(s) — no known advisories or malware.`
      );
    }

    // Re-sync package.json diagnostics cleanly without duplicating existing entries
    const localPkgFindings = scanContent(
      { filePath: 'package.json', content: packageJson },
      { config: activeConfig, allowThreatDisables: allowThreatDisables() }
    );
    setLocalDiagnostics(pkgUri, localPkgFindings);
    updateStatusBar();

    return [...result.findings];
  };

  const runFullWorkspaceScan = async (
    folder: vscode.WorkspaceFolder
  ): Promise<WorkspaceScanSummary> => {
    statusBarItem.text = '$(sync~spin) DevSecure: Scanning...';
    statusBarItem.backgroundColor = undefined;
    statusBarItem.show();

    const { files, urisByPath } = await collectWorkspaceFiles(
      folder,
      activeConfig.ignorePaths,
      activeGitignoreRules
    );
    const allFindings: Finding[] = [];
    diagnosticCollection.clear();

    for (const file of files) {
      const isCriticalEntry = isCriticalExecutionPath(file.filePath);
      const findings = scanContent(
        file,
        isCriticalEntry
          ? { config: activeConfig, allowThreatDisables: allowThreatDisables() }
          : {
              config: activeConfig,
              gitignoreRules: activeGitignoreRules,
              allowThreatDisables: allowThreatDisables(),
            }
      );
      if (findings.length > 0) {
        allFindings.push(...findings);
        const uri = urisByPath.get(file.filePath) ?? vscode.Uri.joinPath(folder.uri, file.filePath);
        setLocalDiagnostics(uri, findings);
      }
    }

    const onlineEnabled = vscode.workspace
      .getConfiguration('devsecure')
      .get<boolean>('enableOnlineMalwareCheck', false);
    if (onlineEnabled) {
      const osvFindings = await runOnlineOsvCheck(folder, true);
      allFindings.push(...osvFindings);
    }

    updateStatusBar();
    return { filesScanned: files.length, allFindings };
  };

  const showThreatModal = async (
    folder: vscode.WorkspaceFolder,
    threats: readonly Finding[],
    filesScanned: number
  ): Promise<void> => {
    const topLines = threats
      .slice(0, STARTUP_MODAL_TOP_ITEMS)
      .map((f) => `• [${f.severity.toUpperCase()}] ${f.filePath}:${f.line} — ${f.title}`);
    if (threats.length > topLines.length) {
      topLines.push(`• ...and ${threats.length - topLines.length} more threat(s).`);
    }

    const detail = [
      `WARNING: Potential malicious code or supply-chain attack detected in "${folder.name}" (${filesScanned} files scanned).`,
      'DO NOT run "npm install", project scripts, or trust tasks until you inspect these files:',
      '',
      ...topLines,
    ].join('\n');

    const choice = await vscode.window.showErrorMessage(
      `DevSecure detected ${threats.length} MALWARE / ATTACK indicator(s) in ${folder.name}!`,
      { modal: true, detail },
      'View Problems',
      'Check Deps Online (OSV.dev)',
      'Generate Report'
    );
    await handleAlertAction(choice);
  };

  const maybeShowStartupAlert = async (
    folder: vscode.WorkspaceFolder,
    summary: WorkspaceScanSummary
  ): Promise<void> => {
    if (summary.allFindings.length === 0) {
      return;
    }

    const mode = vscode.workspace
      .getConfiguration('devsecure')
      .get<StartupAlertMode>('startupAlertMode', 'modalOnCriticalOrHigh');

    if (mode === 'none') {
      return;
    }

    const threats = summary.allFindings.filter((f) => f.category === 'threat');
    if (threats.length > 0) {
      if (mode === 'notification') {
        const choice = await vscode.window.showErrorMessage(
          `DevSecure detected ${threats.length} potential MALWARE / ATTACK indicator(s) in ${folder.name}!`,
          'View Problems',
          'Check Deps Online (OSV.dev)'
        );
        await handleAlertAction(choice);
      } else {
        await showThreatModal(folder, threats, summary.filesScanned);
      }
      return;
    }

    const critical = summary.allFindings.filter((f) => f.severity === 'critical');
    const high = summary.allFindings.filter((f) => f.severity === 'high');
    const blocking = [...critical, ...high];

    if (mode === 'notification') {
      const choice = await vscode.window.showWarningMessage(
        `DevSecure detected ${summary.allFindings.length} security finding(s) in ${folder.name}.`,
        'View Problems',
        'Generate Report'
      );
      await handleAlertAction(choice);
      return;
    }

    if (blocking.length === 0) {
      return;
    }

    const topLines = blocking
      .slice(0, STARTUP_MODAL_TOP_ITEMS)
      .map((f) => `• [${f.severity.toUpperCase()}] ${f.filePath}:${f.line} — ${f.title}`);
    if (blocking.length > topLines.length) {
      topLines.push(`• ...and ${blocking.length - topLines.length} more critical/high issue(s).`);
    }

    const detail = [
      `Scanned ${summary.filesScanned} file(s) locally in "${folder.name}":`,
      `Critical: ${critical.length} | High: ${high.length} | Total: ${summary.allFindings.length}`,
      '',
      ...topLines,
    ].join('\n');

    const choice = await vscode.window.showWarningMessage(
      `DevSecure detected ${blocking.length} high/critical security risk(s) in ${folder.name}.`,
      { modal: true, detail },
      'View Problems',
      'Generate Report'
    );
    await handleAlertAction(choice);
  };

  const scheduleScan = (document: vscode.TextDocument): void => {
    const key = document.uri.toString();
    const existing = pendingTimers.get(key);
    if (existing) {
      clearTimeout(existing);
    }
    const timer = setTimeout(() => {
      pendingTimers.delete(key);
      scanDocument(document);
    }, DEBOUNCE_MS);
    pendingTimers.set(key, timer);
  };

  const configWatcher = vscode.workspace.createFileSystemWatcher(
    '**/{.secrules,.secrules.json,.gitignore}'
  );
  configWatcher.onDidCreate(() => void reloadConfig());
  configWatcher.onDidChange(() => void reloadConfig());
  configWatcher.onDidDelete(() => void reloadConfig());

  const initializeExtension = async (): Promise<void> => {
    await reloadConfig();
    const folder = vscode.workspace.workspaceFolders?.[0];
    const autoScan = vscode.workspace
      .getConfiguration('devsecure')
      .get<boolean>('autoScanOnStartup', true);

    if (folder && autoScan) {
      const summary = await runFullWorkspaceScan(folder);
      await maybeShowStartupAlert(folder, summary);
    }
  };

  void initializeExtension();

  context.subscriptions.push(
    diagnosticCollection,
    outputChannel,
    statusBarItem,
    configWatcher,
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('devsecure')) {
        void reloadConfig();
      }
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      void reloadConfig();
    }),
    vscode.languages.registerCodeActionsProvider(
      [{ scheme: 'file' }, { scheme: 'untitled' }],
      new DevSecureCodeActionProvider(),
      { providedCodeActionKinds: DevSecureCodeActionProvider.providedCodeActionKinds }
    ),
    vscode.workspace.onDidOpenTextDocument(scanDocument),
    vscode.workspace.onDidSaveTextDocument(scanDocument),
    vscode.workspace.onDidChangeTextDocument((event) => scheduleScan(event.document)),
    vscode.workspace.onDidCloseTextDocument((document) => {
      const key = document.uri.toString();
      const existing = pendingTimers.get(key);
      if (existing) {
        clearTimeout(existing);
        pendingTimers.delete(key);
      }
    }),
    vscode.commands.registerCommand('devsecure.openMenu', async () => {
      const picked = await vscode.window.showQuickPick(
        [
          {
            label: '$(shield) Scan Workspace (Local)',
            description: 'Detect malware/attacks, exposed secrets, and code risks',
            command: 'devsecure.scanWorkspace',
          },
          {
            label: '$(file-code) Generate Delivery Audit Report',
            description: 'Export local HTML certificate or Markdown report',
            command: 'devsecure.generateDeliveryReport',
          },
          {
            label: '$(globe) Check Dependencies Online (OSV.dev)',
            description: 'Check package.json names/versions for known malware (opt-in)',
            command: 'devsecure.checkDependenciesOnline',
          },
          {
            label: '$(package) Audit node_modules Install Hooks (Local)',
            description: 'Inspect installed packages for preinstall/postinstall scripts',
            command: 'devsecure.auditNodeModules',
          },
          {
            label: '$(gear) Manage .secrules (Ignore Paths, Rules & Gate)',
            description: 'Add/remove ignored folders, toggle rules, or open .secrules',
            command: 'devsecure.manageSecrules',
          },
          {
            label: '$(sliders) Open DevSecure Settings',
            description: 'Configure startup alerts, .gitignore, and auditor branding',
            command: 'workbench.action.openSettings',
            arg: 'devsecure',
          },
        ],
        { placeHolder: 'DevSecure Code — Select an action' }
      );
      if (!picked) {
        return;
      }
      if (picked.arg !== undefined) {
        await vscode.commands.executeCommand(picked.command, picked.arg);
      } else {
        await vscode.commands.executeCommand(picked.command);
      }
    }),
    vscode.commands.registerCommand('devsecure.initConfig', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }
      const { uri, created } = await createStarterConfig(folder);
      const doc = await vscode.workspace.openTextDocument(uri);
      await vscode.window.showTextDocument(doc);
      void vscode.window.showInformationMessage(
        created
          ? 'DevSecure: Created starter .secrules configuration.'
          : 'DevSecure: Opened existing .secrules configuration.'
      );
    }),
    vscode.commands.registerCommand('devsecure.disableRule', async (ruleId?: string) => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder || !ruleId) {
        return;
      }
      if (!vscode.workspace.isTrusted) {
        void vscode.window.showWarningMessage(
          'DevSecure: Editing .secrules is disabled in Restricted Mode.'
        );
        return;
      }
      await disableRuleInWorkspaceConfig(folder, ruleId);
      await reloadConfig();
      await runFullWorkspaceScan(folder);
      void vscode.window.showInformationMessage(`DevSecure: Disabled ${ruleId} in .secrules.`);
    }),
    vscode.commands.registerCommand('devsecure.ignorePath', async (globPattern?: string) => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder || !globPattern) {
        return;
      }
      if (!vscode.workspace.isTrusted) {
        void vscode.window.showWarningMessage(
          'DevSecure: Editing .secrules is disabled in Restricted Mode.'
        );
        return;
      }
      const uri = await addIgnorePathInWorkspaceConfig(folder, globPattern);
      await reloadConfig();
      await runFullWorkspaceScan(folder);
      const choice = await vscode.window.showInformationMessage(
        `DevSecure: Added "${globPattern}" to .secrules ignorePaths.`,
        'Open .secrules'
      );
      if (choice === 'Open .secrules') {
        const doc = await vscode.workspace.openTextDocument(uri);
        await vscode.window.showTextDocument(doc);
      }
    }),
    vscode.commands.registerCommand('devsecure.manageSecrules', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }
      await reloadConfig();

      const action = await vscode.window.showQuickPick(
        [
          {
            id: 'addIgnore',
            label: '$(add) Add Ignored Folder or Path Glob',
            description: `${activeConfig.ignorePaths.length} currently ignored`,
          },
          {
            id: 'removeIgnore',
            label: '$(trash) Remove Ignored Path',
            description:
              activeConfig.ignorePaths.length > 0
                ? activeConfig.ignorePaths.slice(0, 3).join(', ')
                : 'No ignored paths configured',
          },
          {
            id: 'toggleRules',
            label: '$(eye-closed) Toggle Disabled Rules (Secrets & Vulnerabilities)',
            description: `${activeConfig.disabledRules.length} disabled (malware rules cannot be disabled)`,
          },
          {
            id: 'setGate',
            label: '$(shield) Set Delivery Gate Threshold',
            description: `Current: fail on >= ${activeConfig.failOnSeverity}`,
          },
          {
            id: 'openFile',
            label: '$(json) Open .secrules in Editor',
            description: 'Edit raw JSON with schema autocomplete and validation',
          },
        ],
        { placeHolder: 'DevSecure: Manage .secrules Configuration' }
      );
      if (!action) {
        return;
      }

      if (action.id === 'openFile') {
        await vscode.commands.executeCommand('devsecure.initConfig');
        return;
      }

      if (!vscode.workspace.isTrusted) {
        void vscode.window.showWarningMessage(
          'DevSecure: Editing .secrules is disabled in Restricted Mode. Trust the workspace first.'
        );
        return;
      }

      if (action.id === 'addIgnore') {
        const skipDirs = new Set(['.git', 'node_modules', '.vscode', 'dist', 'build', '.next']);
        const folderChoices: Array<{ label: string; description: string; pattern?: string }> = [];
        try {
          const entries = await vscode.workspace.fs.readDirectory(folder.uri);
          for (const [name, fileType] of entries) {
            if (fileType === vscode.FileType.Directory && !skipDirs.has(name)) {
              const pattern = `${name}/**`;
              if (!activeConfig.ignorePaths.includes(pattern)) {
                folderChoices.push({
                  label: `$(folder) ${pattern}`,
                  description: `Ignore everything inside ${name}/`,
                  pattern,
                });
              }
            }
          }
        } catch {
          // Directory listing failed; fall through to custom glob input.
        }
        folderChoices.sort((a, b) => a.label.localeCompare(b.label));
        folderChoices.push({
          label: '$(edit) Enter custom glob pattern...',
          description: 'Example: scripts/**, e2e/**, **/*.spec.ts',
        });

        const picked = await vscode.window.showQuickPick(folderChoices, {
          placeHolder: 'Select a folder to ignore in .secrules (note: malware rules still scan package.json/.vscode)',
        });
        if (!picked) {
          return;
        }
        let pattern = picked.pattern;
        if (!pattern) {
          pattern = await vscode.window.showInputBox({
            prompt: 'Enter a relative path or glob pattern to ignore in .secrules',
            placeHolder: 'scripts/** or e2e/**/*.spec.ts',
          });
        }
        if (!pattern?.trim()) {
          return;
        }
        await addIgnorePathInWorkspaceConfig(folder, pattern.trim());
        await reloadConfig();
        await runFullWorkspaceScan(folder);
        void vscode.window.showInformationMessage(
          `DevSecure: Added "${pattern.trim()}" to .secrules and rescanned.`
        );
        return;
      }

      if (action.id === 'removeIgnore') {
        if (activeConfig.ignorePaths.length === 0) {
          void vscode.window.showInformationMessage('DevSecure: No ignored paths in .secrules.');
          return;
        }
        const toRemove = await vscode.window.showQuickPick(
          activeConfig.ignorePaths.map((p) => ({ label: p })),
          { placeHolder: 'Select an ignored path to remove from .secrules' }
        );
        if (!toRemove) {
          return;
        }
        await removeIgnorePathInWorkspaceConfig(folder, toRemove.label);
        await reloadConfig();
        await runFullWorkspaceScan(folder);
        void vscode.window.showInformationMessage(
          `DevSecure: Removed "${toRemove.label}" from .secrules and rescanned.`
        );
        return;
      }

      if (action.id === 'toggleRules') {
        const disabledSet = new Set(activeConfig.disabledRules);
        const toggleableRules = DEFAULT_RULES.filter((r) => r.category !== 'threat');
        const picked = await vscode.window.showQuickPick(
          toggleableRules.map((rule) => ({
            label: rule.id,
            description: `[${rule.category.toUpperCase()} / ${rule.severity.toUpperCase()}] ${rule.title}`,
            picked: disabledSet.has(rule.id),
          })),
          {
            canPickMany: true,
            placeHolder: 'Check rules to DISABLE in .secrules (THREAT-* malware rules stay enforced)',
          }
        );
        if (!picked) {
          return;
        }
        await setDisabledRulesInWorkspaceConfig(
          folder,
          picked.map((item) => item.label)
        );
        await reloadConfig();
        await runFullWorkspaceScan(folder);
        void vscode.window.showInformationMessage(
          `DevSecure: Updated disabledRules (${picked.length} disabled) and rescanned.`
        );
        return;
      }

      if (action.id === 'setGate') {
        const severities: Array<{ label: Severity; description: string }> = [
          { label: 'critical', description: 'Fail delivery report only on Critical findings' },
          { label: 'high', description: 'Fail delivery report on Critical or High findings (default)' },
          { label: 'medium', description: 'Fail delivery report on Critical, High, or Medium findings' },
          { label: 'low', description: 'Fail delivery report on any finding' },
        ];
        const picked = await vscode.window.showQuickPick(severities, {
          placeHolder: `Select failOnSeverity gate threshold (current: ${activeConfig.failOnSeverity})`,
        });
        if (!picked) {
          return;
        }
        await setFailOnSeverityInWorkspaceConfig(folder, picked.label);
        await reloadConfig();
        void vscode.window.showInformationMessage(
          `DevSecure: Set failOnSeverity to "${picked.label}" in .secrules.`
        );
      }
    }),
    vscode.commands.registerCommand('devsecure.checkDependenciesOnline', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }
      const findings = await runOnlineOsvCheck(folder, false);
      const threats = findings.filter((f) => f.category === 'threat');
      if (threats.length > 0) {
        await showThreatModal(folder, threats, 1);
      } else if (findings.length > 0) {
        void vscode.window
          .showWarningMessage(
            `DevSecure (OSV.dev): Found ${findings.length} dependency advisory(ies). See Problems panel.`,
            'View Problems'
          )
          .then((choice) => handleAlertAction(choice));
      }
    }),
    vscode.commands.registerCommand('devsecure.auditNodeModules', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }

      const manifests = await collectNodeModulesManifests();
      if (manifests.length === 0) {
        void vscode.window.showInformationMessage(
          'DevSecure: No node_modules directory found. Tip: run "npm install --ignore-scripts" before auditing dependencies.'
        );
        return;
      }

      const hookFindings: Finding[] = [];
      for (const item of manifests) {
        const findings = inspectInstalledPackageLifecycle(item.content, item.filePath);
        if (findings.length > 0) {
          hookFindings.push(...findings);
          diagnosticCollection.set(item.uri, toVsCodeDiagnostics(findings));
        }
      }
      updateStatusBar();

      const highOrCriticalHooks = hookFindings.filter(
        (f) => f.severity === 'critical' || f.severity === 'high'
      );

      if (hookFindings.length === 0) {
        void vscode.window.showInformationMessage(
          `DevSecure: Audited ${manifests.length} installed package(s) in node_modules — no install lifecycle hooks detected.`
        );
      } else if (highOrCriticalHooks.length > 0) {
        await showThreatModal(folder, highOrCriticalHooks, manifests.length);
      } else {
        void vscode.window
          .showInformationMessage(
            `DevSecure: Audited ${manifests.length} package(s) — found ${hookFindings.length} standard build hook(s). See Problems panel.`,
            'View Problems'
          )
          .then((choice) => handleAlertAction(choice));
      }
    }),
    vscode.commands.registerCommand('devsecure.scanWorkspace', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }

      await reloadConfig();
      const summary = await runFullWorkspaceScan(folder);
      const threatCount = summary.allFindings.filter((f) => f.category === 'threat').length;
      if (threatCount > 0) {
        await showThreatModal(
          folder,
          summary.allFindings.filter((f) => f.category === 'threat'),
          summary.filesScanned
        );
      } else {
        void vscode.window.showInformationMessage(
          `DevSecure: Scanned ${summary.filesScanned} files locally — ${summary.allFindings.length} finding(s).`
        );
      }
    }),
    vscode.commands.registerCommand('devsecure.generateDeliveryReport', async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        void vscode.window.showWarningMessage('DevSecure: Open a workspace folder first.');
        return;
      }

      const formatPick = await vscode.window.showQuickPick(
        [
          {
            label: '$(file-code) HTML Certificate (.html)',
            description: 'Print / PDF-ready report using saved defaults',
            format: 'html' as const,
            customize: false,
          },
          {
            label: '$(edit) HTML Certificate — Customize Client & Notes',
            description: 'Set client name, project label, and delivery notes',
            format: 'html' as const,
            customize: true,
          },
          {
            label: '$(markdown) Markdown (.md)',
            description: 'Repository/PR summary using saved defaults',
            format: 'md' as const,
            customize: false,
          },
          {
            label: '$(edit) Markdown — Customize Client & Notes',
            description: 'Set client name, project label, and delivery notes',
            format: 'md' as const,
            customize: true,
          },
        ],
        { placeHolder: 'Select Delivery Audit Report format (100% generated locally)' }
      );
      if (!formatPick) {
        return;
      }

      await reloadConfig();
      let branding = resolveReportBranding(activeConfig.report);
      if (formatPick.customize) {
        const customized = await promptBrandingOverrides(branding, folder.name);
        if (!customized) {
          return;
        }
        branding = customized;
      }

      const { files, urisByPath } = await collectWorkspaceFiles(
        folder,
        activeConfig.ignorePaths,
        activeGitignoreRules
      );
      const gitCommit = await readGitHeadCommit(folder.uri);
      const onlineEnabled = vscode.workspace
        .getConfiguration('devsecure')
        .get<boolean>('enableOnlineMalwareCheck', false);
      const extraFindings = onlineEnabled ? await runOnlineOsvCheck(folder, true) : [];

      const report = await generateScanReport(files, {
        workspaceName: folder.name,
        gitCommit,
        branding,
        extraFindings,
        options: {
          config: activeConfig,
          gitignoreRules: activeGitignoreRules,
          allowThreatDisables: allowThreatDisables(),
        },
      });

      diagnosticCollection.clear();
      const grouped = new Map<string, Finding[]>();
      for (const finding of report.findings) {
        const list = grouped.get(finding.filePath) ?? [];
        list.push(finding);
        grouped.set(finding.filePath, list);
      }
      for (const [filePath, fileFindings] of grouped.entries()) {
        const uri = urisByPath.get(filePath) ?? vscode.Uri.joinPath(folder.uri, filePath);
        diagnosticCollection.set(uri, toVsCodeDiagnostics(fileFindings));
      }
      updateStatusBar();

      const defaultExt = formatPick.format === 'html' ? 'html' : 'md';
      const defaultUri = vscode.Uri.joinPath(folder.uri, `devsecure-report.${defaultExt}`);
      const saveUri = await vscode.window.showSaveDialog({
        defaultUri,
        filters:
          formatPick.format === 'html'
            ? { 'HTML Report': ['html'] }
            : { 'Markdown Report': ['md'] },
      });

      if (!saveUri) {
        return;
      }

      const output =
        formatPick.format === 'html'
          ? formatReportAsHtml(report)
          : formatReportAsMarkdown(report);

      await vscode.workspace.fs.writeFile(saveUri, new TextEncoder().encode(output));
      const action = await vscode.window.showInformationMessage(
        `DevSecure: Report saved (${report.passed ? 'PASSED' : 'ACTION REQUIRED'}, ${report.summary.totalFindings} finding(s)).`,
        'Open Report'
      );

      if (action === 'Open Report') {
        if (formatPick.format === 'html') {
          await vscode.env.openExternal(saveUri);
        } else {
          const doc = await vscode.workspace.openTextDocument(saveUri);
          await vscode.window.showTextDocument(doc);
        }
      }
    }),
    {
      dispose: () => {
        for (const timer of pendingTimers.values()) {
          clearTimeout(timer);
        }
        pendingTimers.clear();
      },
    }
  );
}

async function handleAlertAction(choice: string | undefined): Promise<void> {
  if (choice === 'View Problems') {
    await vscode.commands.executeCommand('workbench.actions.view.problems');
  } else if (choice === 'Check Deps Online (OSV.dev)') {
    await vscode.commands.executeCommand('devsecure.checkDependenciesOnline');
  } else if (choice === 'Generate Report') {
    await vscode.commands.executeCommand('devsecure.generateDeliveryReport');
  }
}

export function deactivate(): void {
  // All subscriptions are disposed automatically via context.subscriptions.
}
