import { sanitizeHexColor } from '../config/projectConfig.js';
import type { Finding, FindingCategory, ScanReport, Severity } from '../domain/types.js';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function severityLabel(severity: Severity): string {
  return severity.toUpperCase();
}

function categoryLabel(category: FindingCategory): string {
  switch (category) {
    case 'threat':
      return 'MALWARE / ATTACK';
    case 'secret':
      return 'SECRET';
    case 'vulnerability':
      return 'VULNERABILITY';
  }
}

function formatAuditorLine(report: ScanReport): string | undefined {
  const b = report.branding;
  if (!b) {
    return undefined;
  }
  const parts = [b.auditorName, b.auditorCompany, b.auditorContact].filter(
    (part): part is string => Boolean(part && part.trim().length > 0)
  );
  return parts.length > 0 ? parts.join(' — ') : undefined;
}

function renderFindingsRows(findings: readonly Finding[]): string {
  return findings
    .map(
      (f) => `
        <tr>
          <td data-cell="type">
            <span class="cat cat-${escapeHtml(f.category)}">${escapeHtml(categoryLabel(f.category))}</span>
            <span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(severityLabel(f.severity))}</span>
          </td>
          <td data-cell="rule">
            <strong>${escapeHtml(f.title)}</strong>
            <div class="rule-id"><code>${escapeHtml(f.ruleId)}</code></div>
          </td>
          <td data-cell="location"><code>${escapeHtml(f.filePath)}:${f.line}:${f.column}</code></td>
          <td data-cell="evidence"><code>${escapeHtml(f.redactedMatch)}</code></td>
          <td data-cell="fix">${escapeHtml(f.recommendation)}</td>
        </tr>`
    )
    .join('');
}

function renderFindingsTable(caption: string, ariaLabel: string, findings: readonly Finding[]): string {
  return `
    <div tabindex="0" role="region" aria-label="${escapeHtml(ariaLabel)}" class="table-wrapper">
      <table class="findings-table">
        <caption class="sr-only">${escapeHtml(caption)}</caption>
        <thead>
          <tr>
            <th scope="col">Type / Severity</th>
            <th scope="col">Rule</th>
            <th scope="col">Location</th>
            <th scope="col">Evidence</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>${renderFindingsRows(findings)}</tbody>
      </table>
    </div>`;
}

/**
 * Formats a ScanReport as a clean Markdown document suitable for PRs or repo handoffs.
 */
export function formatReportAsMarkdown(report: ScanReport): string {
  const status = report.passed ? 'PASSED (No Blocking Risks)' : 'ACTION REQUIRED';
  const projectDisplay = report.branding?.projectLabel ?? report.workspaceName;
  const auditorDisplay = formatAuditorLine(report);

  const lines: string[] = [
    `# ${report.toolName} — Security Delivery Report`,
    '',
    `- **Status:** ${status}`,
    `- **Project:** \`${projectDisplay}\` (Workspace: \`${report.workspaceName}\`)`,
    ...(report.branding?.clientName ? [`- **Prepared For (Client):** ${report.branding.clientName}`] : []),
    ...(auditorDisplay ? [`- **Prepared By (Auditor):** ${auditorDisplay}`] : []),
    ...(report.branding?.deliveryNotes ? [`- **Delivery Scope / Notes:** ${report.branding.deliveryNotes}`] : []),
    `- **Generated At:** ${report.generatedAt}`,
    ...(report.gitCommit ? [`- **Git Commit:** \`${report.gitCommit}\``] : []),
    `- **Execution Mode:** 100% Local Client-Side Audit (Zero Cloud Upload)`,
    ...(report.coverage
      ? [
          `- **Audit Coverage:** ${report.coverage.activeRulesCount} active checks (${report.coverage.threatRulesCount} malware/supply-chain checks, ${report.coverage.secretRulesCount} credential checks, ${report.coverage.vulnerabilityRulesCount} code/bundle checks)`,
        ]
      : []),
    ...(report.governance
      ? [
          `- **Gate Threshold:** Fail on \`${report.governance.failOnSeverity}\` or above | **Custom Rules:** ${report.governance.customRulesCount} | **Ignored Path Globs:** ${report.governance.ignorePathsCount} | **Disabled Rules:** ${
            report.governance.disabledRules.length > 0
              ? report.governance.disabledRules.map((id) => `\`${id}\``).join(', ')
              : 'None'
          }`,
        ]
      : []),
    `- **Report Integrity (SHA-256):** \`${report.integrityHash}\``,
    '',
    '## Summary',
    '',
    `| Metric | Value |`,
    `| --- | ---: |`,
    `| Files Scanned | ${report.summary.filesScanned} |`,
    `| Files Skipped | ${report.summary.filesSkipped} |`,
    `| Total Findings | ${report.summary.totalFindings} |`,
    ...(report.summary.byCategory
      ? [
          `| Malware / Supply-Chain Threats | ${report.summary.byCategory.threat} |`,
          `| Exposed Secrets | ${report.summary.byCategory.secret} |`,
          `| Code Vulnerabilities | ${report.summary.byCategory.vulnerability} |`,
        ]
      : []),
    `| Critical | ${report.summary.bySeverity.critical} |`,
    `| High | ${report.summary.bySeverity.high} |`,
    `| Medium | ${report.summary.bySeverity.medium} |`,
    `| Low | ${report.summary.bySeverity.low} |`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push(
      '## Findings & Verification Assurance',
      '',
      'No malware indicators, exposed credentials, or risky code patterns were detected across the audited workspace.',
      ''
    );
  } else {
    lines.push(
      '## Findings',
      '',
      '| Category | Severity | Rule | Location | Redacted Evidence | Recommendation |',
      '| --- | --- | --- | --- | --- | --- |'
    );
    for (const f of report.findings) {
      const loc = `\`${f.filePath}:${f.line}:${f.column}\``;
      const evidence = `\`${f.redactedMatch.replaceAll('`', '\\`')}\``;
      lines.push(
        `| ${categoryLabel(f.category)} | ${severityLabel(f.severity)} | \`${f.ruleId}\` ${f.title} | ${loc} | ${evidence} | ${f.recommendation} |`
      );
    }
    lines.push('');
  }

  const hideClean = report.branding?.hideCleanFilesInManifest === true;
  const manifestFiles = hideClean
    ? report.auditedFiles.filter((file) => file.findingsCount > 0)
    : report.auditedFiles;

  lines.push('## Audited Files Manifest', '');
  if (hideClean) {
    const cleanCount = report.auditedFiles.length - manifestFiles.length;
    lines.push(`*${cleanCount} clean file(s) omitted from detailed table (${report.auditedFiles.length} total files hashed).*`, '');
  }

  if (manifestFiles.length > 0) {
    lines.push('| File | SHA-256 | Findings |', '| --- | --- | ---: |');
    for (const file of manifestFiles) {
      lines.push(`| \`${file.filePath}\` | \`${file.sha256.slice(0, 16)}...\` | ${file.findingsCount} |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Formats a ScanReport as a self-contained, priority-first HTML delivery certificate.
 * Uses native <details> disclosures with zero JavaScript for non-essential sections.
 */
export function formatReportAsHtml(report: ScanReport): string {
  const accentColor = sanitizeHexColor(report.branding?.accentColor);
  const projectDisplay = report.branding?.projectLabel ?? report.workspaceName;
  const auditorDisplay = formatAuditorLine(report);

  const threats = report.findings.filter((f) => f.category === 'threat');
  const secrets = report.findings.filter((f) => f.category === 'secret');
  const blockingVulns = report.findings.filter(
    (f) => f.category === 'vulnerability' && (f.severity === 'critical' || f.severity === 'high')
  );
  const advisoryVulns = report.findings.filter(
    (f) => f.category === 'vulnerability' && (f.severity === 'medium' || f.severity === 'low')
  );

  const threatCount = threats.length;
  const secretCount = secrets.length;
  const vulnCount = blockingVulns.length + advisoryVulns.length;

  const statusClass =
    threatCount > 0 ? 'badge-threat' : report.passed ? 'badge-pass' : 'badge-fail';
  const statusText =
    threatCount > 0
      ? 'CRITICAL — Malware / Attack Risk'
      : report.passed
        ? 'PASSED — Safe for Delivery'
        : 'ACTION REQUIRED — Blocking Risks';

  const hideClean = report.branding?.hideCleanFilesInManifest === true;
  const sortedManifest = [...report.auditedFiles].sort(
    (a, b) => b.findingsCount - a.findingsCount || a.filePath.localeCompare(b.filePath)
  );
  const manifestFiles = hideClean
    ? sortedManifest.filter((file) => file.findingsCount > 0)
    : sortedManifest;
  const cleanFilesCount = report.auditedFiles.length - manifestFiles.length;

  const fileRows =
    manifestFiles.length === 0
      ? `<tr><td colspan="3" class="empty">All ${report.auditedFiles.length} audited files passed with 0 findings (hidden per manifest preference).</td></tr>`
      : manifestFiles
          .map(
            (file) => `
        <tr>
          <td data-cell="file"><code>${escapeHtml(file.filePath)}</code></td>
          <td data-cell="sha"><code>${escapeHtml(file.sha256)}</code></td>
          <td data-cell="findings" class="num">${file.findingsCount}</td>
        </tr>`
          )
          .join('');

  const noBlockingRisks = threatCount === 0 && secretCount === 0 && blockingVulns.length === 0;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DevSecure Code — Audit Report (${escapeHtml(projectDisplay)})</title>
  <style>
    :root {
      --bg: #f8fafc;
      --card: #ffffff;
      --subtle: #f1f5f9;
      --text: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --accent: ${accentColor};
      --pass-bg: #dcfce7;
      --pass-fg: #166534;
      --fail-bg: #fee2e2;
      --fail-fg: #991b1b;
      --threat-bg: #7f1d1d;
      --threat-fg: #ffffff;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 28px 20px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      font-variant-numeric: tabular-nums;
    }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
    }
    .container { max-width: 1040px; margin: 0 auto; display: grid; gap: 18px; }

    /* Executive Header */
    .header {
      background: var(--card);
      border: 1px solid var(--border);
      border-top: 4px solid var(--accent);
      border-radius: 12px;
      padding: 22px 24px;
    }
    .header-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
    }
    .eyebrow {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--accent);
      margin-bottom: 4px;
    }
    h1 { margin: 0; font-size: 22px; letter-spacing: -0.01em; }
    .subtitle { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
    .badge {
      padding: 6px 14px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 12px;
      white-space: nowrap;
    }
    .badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
    .badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
    .badge-threat { background: var(--threat-bg); color: var(--threat-fg); }

    .parties {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 12px;
      margin-top: 16px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
    }
    .party-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 14px;
      font-size: 13px;
    }
    .party-label { font-size: 11px; color: var(--muted); text-transform: uppercase; font-weight: 700; letter-spacing: 0.04em; }
    .party-val { margin-top: 2px; font-weight: 600; }
    .notes {
      margin-top: 12px;
      padding: 10px 14px;
      background: var(--bg);
      border-left: 3px solid var(--accent);
      border-radius: 0 8px 8px 0;
      font-size: 13px;
    }
    .meta-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 18px;
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
    }

    /* Priority KPI Row */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .kpi {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .kpi-danger { border-color: #fca5a5; background: #fef2f2; }
    .kpi-warn { border-color: #fcd34d; background: #fffbeb; }
    .kpi-safe { border-color: #86efac; background: #f0fdf4; }
    .kpi-label { font-size: 12px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
    .kpi-val { font-size: 28px; font-weight: 800; line-height: 1; }

    /* Threat Banner & Clean Banner */
    .banner {
      border-radius: 12px;
      padding: 14px 18px;
      font-size: 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }
    .banner-threat {
      background: #7f1d1d;
      color: #ffffff;
      border: 1px solid #450a0a;
    }
    .banner-safe {
      background: #f0fdf4;
      color: #166534;
      border: 1px solid #bbf7d0;
    }

    /* Priority Sections */
    .section {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
    }
    .section-threat { border-color: #fca5a5; }
    .section-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }
    h2 { margin: 0; font-size: 16px; display: flex; align-items: center; gap: 8px; }
    .pill {
      display: inline-flex;
      align-items: center;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      background: var(--subtle);
      color: var(--text);
    }
    .pill-threat { background: #7f1d1d; color: #fff; }
    .pill-secret { background: #fee2e2; color: #991b1b; }
    .pill-blocking { background: #ffedd5; color: #9a3412; }

    /* Collapsible Disclosures (<details>) */
    details.disclosure {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
    }
    details.disclosure > summary {
      list-style: none;
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 14px 18px;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      user-select: none;
    }
    details.disclosure > summary::-webkit-details-marker { display: none; }
    details.disclosure > summary:hover { background: var(--bg); border-radius: 12px; }
    details.disclosure[open] > summary:hover { border-radius: 12px 12px 0 0; }
    details.disclosure > summary::before {
      content: "";
      inline-size: 0.55em;
      block-size: 0.55em;
      flex-shrink: 0;
      border-inline-end: 2px solid currentColor;
      border-block-end: 2px solid currentColor;
      transform: rotate(-45deg);
      margin-inline-end: 2px;
    }
    details.disclosure[open] > summary::before {
      transform: rotate(45deg);
    }
    @media (prefers-reduced-motion: no-preference) {
      details.disclosure > summary::before { transition: transform 0.18s ease; }
      details.disclosure::details-content {
        interpolate-size: allow-keywords;
        overflow: clip;
        contain: layout;
        transition: block-size 0.24s ease, content-visibility 0.24s ease allow-discrete;
      }
      details.disclosure:not([open])::details-content { block-size: 0; }
    }
    .disclosure-body {
      padding: 0 18px 18px;
      border-top: 1px solid var(--border);
      padding-top: 14px;
    }
    .summary-meta {
      color: var(--muted);
      font-weight: 400;
      font-size: 13px;
    }

    /* Responsive Tables */
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(520px, 72vh);
      container-type: inline-size;
    }
    table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 13px; }
    thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--card);
      color: var(--muted);
      font-weight: 600;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      border-bottom: 1px solid var(--border);
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    tbody tr:last-child td { border-bottom: 0; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-word; }
    .rule-id { margin-top: 2px; color: var(--muted); }
    .num { text-align: right; }
    .empty { text-align: center; color: var(--muted); padding: 18px; }
    .hint { font-size: 12px; color: var(--muted); margin: 0 0 10px; }

    .cat, .sev {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 6px;
      font-weight: 700;
      font-size: 10px;
      letter-spacing: 0.03em;
      margin-bottom: 3px;
    }
    .cat-threat { background: #7f1d1d; color: #ffffff; }
    .cat-secret { background: #e0e7ff; color: #3730a3; }
    .cat-vulnerability { background: var(--subtle); color: #334155; }
    .sev-critical { background: #fee2e2; color: #991b1b; }
    .sev-high { background: #ffedd5; color: #9a3412; }
    .sev-medium { background: #fef9c3; color: #854d0e; }
    .sev-low { background: #e0f2fe; color: #075985; }

    .checks-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 10px;
      font-size: 13px;
      color: var(--muted);
    }
    .check-item {
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--bg);
    }
    .check-item strong { color: var(--text); display: block; margin-bottom: 3px; }
    .gov-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 18px;
      margin-top: 12px;
      font-size: 12px;
      color: var(--muted);
    }

    .footer { font-size: 12px; color: var(--muted); text-align: center; padding: 4px 0; }

    @container (width < 640px) {
      .findings-table, .findings-table thead, .findings-table tbody, .findings-table tr, .findings-table td {
        display: block;
      }
      .findings-table thead { display: none; }
      .findings-table tr {
        margin-block-end: 10px;
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 8px 10px;
      }
      .findings-table td { border-bottom: 0; padding: 4px 0; }
      .findings-table td[data-cell="location"]::before { content: "Location: "; font-weight: 600; color: var(--muted); }
      .findings-table td[data-cell="evidence"]::before { content: "Evidence: "; font-weight: 600; color: var(--muted); }
      .findings-table td[data-cell="fix"]::before { content: "Action: "; font-weight: 600; color: var(--muted); }
    }

    @media print {
      body { background: #fff; padding: 0; }
      .header, .kpi, .section, details.disclosure { break-inside: avoid; }
      .table-wrapper { max-block-size: none; overflow: visible; }
    }
  </style>
</head>
<body>
  <main class="container">
    <header class="header">
      <div class="header-top">
        <div>
          <div class="eyebrow">Client Delivery Security Certificate</div>
          <h1>${escapeHtml(projectDisplay)}</h1>
          <p class="subtitle">${escapeHtml(report.toolName)} — 100% Local Client-Side Audit (Zero Cloud Code Transfer)</p>
        </div>
        <span class="badge ${statusClass}">${escapeHtml(statusText)}</span>
      </div>

      ${
        auditorDisplay || report.branding?.clientName
          ? `<div class="parties">
              ${
                auditorDisplay
                  ? `<div class="party-box"><div class="party-label">Prepared By</div><div class="party-val">${escapeHtml(auditorDisplay)}</div></div>`
                  : ''
              }
              ${
                report.branding?.clientName
                  ? `<div class="party-box"><div class="party-label">Prepared For</div><div class="party-val">${escapeHtml(report.branding.clientName)}</div></div>`
                  : ''
              }
            </div>`
          : ''
      }

      ${
        report.branding?.deliveryNotes
          ? `<div class="notes"><strong>Delivery Scope:</strong> ${escapeHtml(report.branding.deliveryNotes)}</div>`
          : ''
      }

      <div class="meta-strip">
        <span><strong>Workspace:</strong> ${escapeHtml(report.workspaceName)}</span>
        ${report.gitCommit ? `<span><strong>Commit:</strong> <code>${escapeHtml(report.gitCommit)}</code></span>` : ''}
        <span><strong>Files Scanned:</strong> ${report.summary.filesScanned}</span>
        <span><strong>Gate:</strong> Fail &ge; <code>${escapeHtml(report.governance?.failOnSeverity ?? 'high')}</code></span>
        <span><strong>Generated:</strong> ${escapeHtml(report.generatedAt)}</span>
      </div>
    </header>

    <section class="kpi-grid" aria-label="Security Priority Summary">
      <div class="kpi ${threatCount > 0 ? 'kpi-danger' : 'kpi-safe'}">
        <div>
          <div class="kpi-label">Malware / Attacks</div>
          <div class="kpi-sub">${threatCount > 0 ? 'Immediate inspection required' : 'No hostile scripts or droppers'}</div>
        </div>
        <div class="kpi-val">${threatCount}</div>
      </div>
      <div class="kpi ${secretCount > 0 ? 'kpi-danger' : 'kpi-safe'}">
        <div>
          <div class="kpi-label">Exposed Secrets</div>
          <div class="kpi-sub">${secretCount > 0 ? 'Rotate &amp; remove credentials' : 'No leaked keys detected'}</div>
        </div>
        <div class="kpi-val">${secretCount}</div>
      </div>
      <div class="kpi ${blockingVulns.length > 0 ? 'kpi-warn' : ''}">
        <div>
          <div class="kpi-label">Code Vulnerabilities</div>
          <div class="kpi-sub">${blockingVulns.length} blocking &middot; ${advisoryVulns.length} advisory</div>
        </div>
        <div class="kpi-val">${vulnCount}</div>
      </div>
    </section>

    ${
      threatCount > 0
        ? `<div class="banner banner-threat" role="alert">
            <strong>STOP — Potential Malware or Supply-Chain Attack Detected.</strong>
            <span>Do not run install scripts, tasks, or start commands until the items below are verified.</span>
          </div>`
        : noBlockingRisks
          ? `<div class="banner banner-safe">
              <strong>No Malware Threats, Exposed Secrets, or Blocking Vulnerabilities Detected.</strong>
              <span>${advisoryVulns.length > 0 ? `${advisoryVulns.length} optional advisory item(s) available below.` : 'All local security gates passed.'}</span>
            </div>`
          : ''
    }

    ${
      threats.length > 0
        ? `<section class="section section-threat">
            <div class="section-head">
              <h2>Malware &amp; Supply-Chain Threats <span class="pill pill-threat">${threats.length}</span></h2>
            </div>
            ${renderFindingsTable('Malware and supply-chain threats', 'Malware and supply-chain threats', threats)}
          </section>`
        : ''
    }

    ${
      secrets.length > 0
        ? `<section class="section">
            <div class="section-head">
              <h2>Exposed Credentials &amp; Secrets <span class="pill pill-secret">${secrets.length}</span></h2>
            </div>
            ${renderFindingsTable('Exposed credentials and secrets', 'Exposed credentials and secrets', secrets)}
          </section>`
        : ''
    }

    ${
      blockingVulns.length > 0
        ? `<section class="section">
            <div class="section-head">
              <h2>Blocking Code Vulnerabilities (Critical / High) <span class="pill pill-blocking">${blockingVulns.length}</span></h2>
            </div>
            ${renderFindingsTable('Blocking code vulnerabilities', 'Blocking code vulnerabilities', blockingVulns)}
          </section>`
        : ''
    }

    ${
      advisoryVulns.length > 0
        ? `<details class="disclosure">
            <summary>Advisory Code Findings (Medium / Low) <span class="pill">${advisoryVulns.length}</span> <span class="summary-meta">— non-blocking; click to inspect</span></summary>
            <div class="disclosure-body">
              ${renderFindingsTable('Advisory medium and low findings', 'Advisory medium and low findings', advisoryVulns)}
            </div>
          </details>`
        : ''
    }

    ${
      report.coverage
        ? `<details class="disclosure">
            <summary>Audit Coverage &amp; Governance Policy <span class="pill">${report.coverage.activeRulesCount} checks</span> <span class="summary-meta">— scope &amp; disabled rules</span></summary>
            <div class="disclosure-body">
              <div class="checks-grid">
                <div class="check-item">
                  <strong>Malware &amp; Supply-Chain (${report.coverage.threatRulesCount} checks)</strong>
                  VS Code folderOpen auto-tasks, package.json lifecycle hooks &amp; dangerous scripts, untrusted tarballs, obfuscated eval/Base64/hex droppers, curl/PowerShell one-liners, and SSH/wallet stealers.
                </div>
                <div class="check-item">
                  <strong>Credential Scanning (${report.coverage.secretRulesCount} checks)</strong>
                  Cloud keys (AWS, GCP/Firebase), AI keys (OpenAI, Anthropic), Stripe, GitHub, Slack, SendGrid, Supabase service_role JWTs, private keys, DB URIs, and committed .env secrets.
                </div>
                <div class="check-item">
                  <strong>Code &amp; Bundle Security (${report.coverage.vulnerabilityRulesCount} checks)</strong>
                  Frontend secret exposure (VITE_/NEXT_PUBLIC_/REACT_APP_), SQL template interpolation, shell/eval injection, hardcoded JWT secrets, CORS wildcard credentials, weak crypto, and DOM XSS sinks.
                </div>
              </div>
              ${
                report.governance
                  ? `<div class="gov-row">
                      <span><strong>Disabled Rules:</strong> ${
                        report.governance.disabledRules.length > 0
                          ? report.governance.disabledRules.map((id) => `<code>${escapeHtml(id)}</code>`).join(', ')
                          : 'None'
                      }</span>
                      <span><strong>Custom Rules:</strong> ${report.governance.customRulesCount}</span>
                      <span><strong>Ignored Globs:</strong> ${report.governance.ignorePathsCount}</span>
                      <span><strong>Version:</strong> ${escapeHtml(report.version)}</span>
                    </div>`
                  : ''
              }
            </div>
          </details>`
        : ''
    }

    <details class="disclosure">
      <summary>Audited Files Manifest <span class="pill">${report.auditedFiles.length} files</span> <span class="summary-meta">— SHA-256 verification digests</span></summary>
      <div class="disclosure-body">
        ${
          hideClean
            ? `<p class="hint">Showing files with findings only (${cleanFilesCount} clean file(s) omitted; all ${report.auditedFiles.length} files were verified and hashed).</p>`
            : ''
        }
        <div tabindex="0" role="region" aria-label="Audited files SHA-256 manifest" class="table-wrapper">
          <table>
            <caption class="sr-only">Audited files SHA-256 manifest</caption>
            <thead>
              <tr>
                <th scope="col">File</th>
                <th scope="col">SHA-256 Digest</th>
                <th scope="col" class="num">Findings</th>
              </tr>
            </thead>
            <tbody>${fileRows}</tbody>
          </table>
        </div>
      </div>
    </details>

    <footer class="footer">
      Tamper-Evident Report Integrity SHA-256: <code>${escapeHtml(report.integrityHash)}</code>
    </footer>
  </main>
</body>
</html>`;
}
