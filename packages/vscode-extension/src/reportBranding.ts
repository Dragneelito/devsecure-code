import { type ReportBranding, sanitizeHexColor } from '@devsecure/core';
import * as vscode from 'vscode';

function nonEmpty(value: string | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Merges global VS Code report settings with project-level `.secrules` branding overrides.
 */
export function resolveReportBranding(projectBranding?: ReportBranding): ReportBranding {
  const cfg = vscode.workspace.getConfiguration('devsecure.report');

  const auditorName = projectBranding?.auditorName ?? nonEmpty(cfg.get<string>('auditorName'));
  const auditorCompany =
    projectBranding?.auditorCompany ?? nonEmpty(cfg.get<string>('auditorCompany'));
  const auditorContact =
    projectBranding?.auditorContact ?? nonEmpty(cfg.get<string>('auditorContact'));
  const accentColor = sanitizeHexColor(
    projectBranding?.accentColor ?? nonEmpty(cfg.get<string>('accentColor'))
  );
  const hideCleanFilesInManifest =
    projectBranding?.hideCleanFilesInManifest ?? cfg.get<boolean>('hideCleanFilesInManifest', false);

  return {
    ...(auditorName ? { auditorName } : {}),
    ...(auditorCompany ? { auditorCompany } : {}),
    ...(auditorContact ? { auditorContact } : {}),
    ...(projectBranding?.clientName ? { clientName: projectBranding.clientName } : {}),
    ...(projectBranding?.projectLabel ? { projectLabel: projectBranding.projectLabel } : {}),
    ...(projectBranding?.deliveryNotes ? { deliveryNotes: projectBranding.deliveryNotes } : {}),
    accentColor,
    hideCleanFilesInManifest,
  };
}

/**
 * Prompts the user to customize client name, project label, and delivery notes for this report.
 */
export async function promptBrandingOverrides(
  base: ReportBranding,
  workspaceName: string
): Promise<ReportBranding | undefined> {
  const clientName = await vscode.window.showInputBox({
    title: 'DevSecure Delivery Report (1/3)',
    prompt: 'Client or recipient name (optional)',
    value: base.clientName ?? '',
    placeHolder: 'e.g. Acme Corp',
  });
  if (clientName === undefined) {
    return undefined;
  }

  const projectLabel = await vscode.window.showInputBox({
    title: 'DevSecure Delivery Report (2/3)',
    prompt: 'Project display name',
    value: base.projectLabel ?? workspaceName,
    placeHolder: workspaceName,
  });
  if (projectLabel === undefined) {
    return undefined;
  }

  const deliveryNotes = await vscode.window.showInputBox({
    title: 'DevSecure Delivery Report (3/3)',
    prompt: 'Delivery scope or audit notes (optional)',
    value: base.deliveryNotes ?? '',
    placeHolder: 'e.g. Pre-production handoff audit for v1.0 release',
  });
  if (deliveryNotes === undefined) {
    return undefined;
  }

  return {
    ...base,
    clientName: nonEmpty(clientName),
    projectLabel: nonEmpty(projectLabel),
    deliveryNotes: nonEmpty(deliveryNotes),
  };
}
