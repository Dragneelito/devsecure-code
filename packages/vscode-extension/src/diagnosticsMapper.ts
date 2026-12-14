import type { Finding, Severity } from '@devsecure/core';
import * as vscode from 'vscode';

function mapSeverity(severity: Severity): vscode.DiagnosticSeverity {
  switch (severity) {
    case 'critical':
    case 'high':
      return vscode.DiagnosticSeverity.Error;
    case 'medium':
      return vscode.DiagnosticSeverity.Warning;
    case 'low':
      return vscode.DiagnosticSeverity.Information;
  }
}

/**
 * Converts core Finding objects into native VS Code diagnostics.
 */
export function toVsCodeDiagnostics(findings: readonly Finding[]): vscode.Diagnostic[] {
  return findings.map((finding) => {
    const startLine = Math.max(0, finding.line - 1);
    const startCol = Math.max(0, finding.column - 1);
    const endCol = Math.max(startCol + 1, finding.endColumn - 1);

    const range = new vscode.Range(startLine, startCol, startLine, endCol);
    const prefix = finding.category === 'threat' ? '[MALWARE / ATTACK] ' : '';
    const message = `${prefix}${finding.title}. ${finding.recommendation}`;
    const diagnostic = new vscode.Diagnostic(range, message, mapSeverity(finding.severity));
    diagnostic.source = 'DevSecure';
    diagnostic.code = finding.ruleId;
    return diagnostic;
  });
}
