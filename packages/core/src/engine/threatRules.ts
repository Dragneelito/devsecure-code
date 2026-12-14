import type { RuleDefinition } from '../domain/types.js';

const BENIGN_HOOK_PATTERNS = [
  /^husky(?:\s+install)?$/i,
  /^is-ci\s*\|\|\s*husky(?:\s+install)?$/i,
  /^npx\s+husky\b/i,
  /^patch-package$/i,
  /^prisma\s+generate$/i,
  /^next\s+telemetry\b/i,
];

const SEMVER_OR_PKG_SPEC =
  /^(?:[\^~><=*v]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\s*\|\|\s*.*)?|latest|next|canary|workspace:.*|npm:.*|catalog:.*)$/i;

const HIGH_RISK_SCRIPT_COMMAND =
  /(?:\b(?:curl|wget|powershell|pwsh|cmd(?:\.exe)?|irm|iwr|iex|mshta|certutil|rundll32|wscript|cscript)\b|(?:bash|sh)\s+-c\b|\|\s*(?:ba)?sh\b|\bnode\s+-e\b|\bpython[23]?\s+-c\b|https?:\/\/|base64|atob|Buffer\.from|eval\(|chmod\s+\+x)/i;

function extractJsonStringValue(lineText: string): string | undefined {
  const valueMatch = /:\s*"((?:[^"\\]|\\.)*)"/.exec(lineText);
  return valueMatch ? valueMatch[1].trim() : undefined;
}

function isSuspiciousLifecycleHook(lineText: string): boolean {
  const command = extractJsonStringValue(lineText);
  if (!command) {
    return false;
  }
  if (SEMVER_OR_PKG_SPEC.test(command)) {
    return false;
  }
  if (BENIGN_HOOK_PATTERNS.some((rx) => rx.test(command))) {
    return false;
  }
  return true;
}

function isCriticalLifecycleHook(lineText: string): boolean {
  const command = extractJsonStringValue(lineText);
  if (!command || SEMVER_OR_PKG_SPEC.test(command)) {
    return false;
  }
  return HIGH_RISK_SCRIPT_COMMAND.test(command);
}

export const THREAT_RULES: readonly RuleDefinition[] = [
  {
    id: 'THREAT-VSCODE-FOLDER-OPEN',
    title: 'VS Code automatic task execution on folder open',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects .vscode/tasks.json configured with runOn: "folderOpen", a common Fiverr/Upwork attack vector that executes commands automatically when trusting a folder.',
    recommendation:
      'DO NOT trust this workspace or run tasks until you inspect the command in .vscode/tasks.json and delete malicious entries.',
    pattern: /"runOn"\s*:\s*"folderOpen"/gi,
    fileFilter: /(?:^|\/)\.vscode\/tasks\.json$/i,
  },
  {
    id: 'THREAT-PKG-LIFECYCLE-CRITICAL',
    title: 'High-risk command in package.json install lifecycle hook',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects preinstall/install/postinstall hooks invoking shells, network downloaders, or inline eval/encoded payloads on npm install.',
    recommendation:
      'DO NOT run npm install. Inspect the script command and use "npm install --ignore-scripts" inside an isolated VM/container if needed.',
    pattern: /"(?:preinstall|install|postinstall)"\s*:\s*"(?:[^"\\]|\\.)*"/g,
    fileFilter: /(?:^|\/)package\.json$/i,
    customValidator: (_val, lineText) =>
      isSuspiciousLifecycleHook(lineText) && isCriticalLifecycleHook(lineText),
  },
  {
    id: 'THREAT-PKG-LIFECYCLE-HOOK',
    title: 'Install lifecycle hook runs automatically during npm install',
    category: 'threat',
    severity: 'high',
    description:
      'Detects non-trivial preinstall, install, or postinstall scripts in package.json that execute automatically during package installation.',
    recommendation:
      'Inspect the target script before running npm install, or run "npm install --ignore-scripts" first.',
    pattern: /"(?:preinstall|install|postinstall)"\s*:\s*"(?:[^"\\]|\\.)*"/g,
    fileFilter: /(?:^|\/)package\.json$/i,
    customValidator: (_val, lineText) =>
      isSuspiciousLifecycleHook(lineText) && !isCriticalLifecycleHook(lineText),
  },
  {
    id: 'THREAT-PKG-SCRIPT-DANGEROUS',
    title: 'Dangerous shell/downloader/encoded command in package.json script',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects non-install scripts (such as dev, start, build, prepare) invoking remote downloaders, encoded PowerShell, or inline eval droppers.',
    recommendation:
      'DO NOT run npm scripts until you inspect and verify the target command.',
    pattern: /"(?!(?:preinstall|install|postinstall)\b)[a-zA-Z0-9_:-]+"\s*:\s*"(?:[^"\\]|\\.)*"/g,
    fileFilter: /(?:^|\/)package\.json$/i,
    customValidator: (_val, lineText) => {
      const cmd = extractJsonStringValue(lineText);
      if (!cmd || SEMVER_OR_PKG_SPEC.test(cmd)) {
        return false;
      }
      // Match clear dropper indicators (avoid flagging normal repository/homepage URLs)
      return /(?:\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:ba)?sh\b|\b(?:powershell|pwsh)\b[^\n]*(?:-enc|\b(?:irm|iwr|iex)\b)|\b(?:mshta|certutil|rundll32)\b|\bnode\s+-e\b[^\n]*(?:eval|atob|Buffer\.from|child_process)|\bpython[23]?\s+-c\b[^\n]*(?:exec|base64))/i.test(
        cmd
      );
    },
  },
  {
    id: 'THREAT-PKG-UNTRUSTED-SOURCE',
    title: 'External tarball or non-registry dependency source in package.json',
    category: 'threat',
    severity: 'high',
    description:
      'Detects dependencies loaded from raw HTTP/HTTPS tarballs, git+http URLs, or local .tgz archives that bypass standard registry auditing.',
    recommendation:
      'Verify the origin and contents of this external dependency before installing.',
    pattern: /"[^"]+"\s*:\s*"(?:https?:\/\/[^"]+\.(?:tgz|tar\.gz)|git\+https?:\/\/[^"]+|file:[^"]+\.(?:tgz|tar\.gz))"/gi,
    fileFilter: /(?:^|\/)package\.json$/i,
  },
  {
    id: 'THREAT-OBFUSCATED-EXEC',
    title: 'Obfuscated payload dynamically executed or decoded',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects runtime decoding of Base64/Hex payloads passed into eval/Function/vm or large inline encoded Buffer payloads — a hallmark of trojanized droppers.',
    recommendation:
      'DO NOT execute this project. Decode the payload safely without running it to confirm whether it is a stealer/dropper.',
    pattern: /(?:\b(?:eval|new\s+Function|Function|vm\.runIn(?:This|New)Context)\s*\([^;\n]{0,120}(?:Buffer\.from|atob|unescape|fromCharCode)\b|\bBuffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{120,}['"]\s*,\s*['"](?:base64|hex)['"]\s*\))/g,
    excludeFileFilter: /\.(?:md|mdx|txt|css|map)$/i,
    skipInComments: true,
  },
  {
    id: 'THREAT-HEX-ARRAY-OBFUSCATION',
    title: 'Heavily obfuscated JavaScript dropper signature (_0x identifier)',
    category: 'threat',
    severity: 'high',
    description:
      'Detects classic obfuscator symbol tables (_0x...) rarely present in legitimate uncompiled source repositories.',
    recommendation:
      'Inspect why obfuscated code exists inside source files before running this project.',
    pattern: /\b(?:var|let|const|function)\s+_0x[a-f0-9]{4,}\b/g,
    excludeFileFilter: /\.(?:md|mdx|txt|min\.js|map)$/i,
    skipInComments: true,
  },
  {
    id: 'THREAT-DOWNLOAD-AND-EXEC',
    title: 'Remote download-and-execute dropper command',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects shell, PowerShell, or LOLBin one-liners that fetch remote code and execute it.',
    recommendation:
      'DO NOT run this project or command; inspect the target URL in isolation.',
    pattern: /(?:(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:ba)?sh\b|(?:powershell(?:\.exe)?|pwsh)\s+[^\n]*(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}|(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\s+[^\n|]+\|\s*(?:iex|Invoke-Expression))|python[23]?\s+-c\s+['"][^'"]*(?:exec\s*\(|base64\.b64decode)|\b(?:mshta\s+https?:\/\/|certutil\s+-urlcache))/gi,
    excludeFileFilter: /(?:^|\/)package\.json$|\.(?:md|mdx|txt)$/i,
    skipInComments: true,
  },
  {
    id: 'THREAT-HOST-CREDENTIAL-EXFIL',
    title: 'Suspicious access to host SSH keys, browser profiles, or crypto wallets',
    category: 'threat',
    severity: 'critical',
    description:
      'Detects source or scripts referencing personal workstation credential stores (~/.ssh private keys, .npmrc/.aws credentials, browser Login Data, or crypto wallet extensions).',
    recommendation:
      'DO NOT run this code on your main machine; legitimate web/app projects do not read your personal SSH keys, browser passwords, or wallet directories.',
    pattern: /(?:\/\.ssh\/id_(?:rsa|ed25519|ecdsa)|\\\.ssh\\id_(?:rsa|ed25519)|\/\.aws\/credentials|\/\.npmrc\b|\/\.docker\/config\.json|\\Google\\Chrome\\User Data\\[^'"\n]*(?:Login Data|Local Extension Settings|Cookies)|\\Microsoft\\Edge\\User Data\\[^'"\n]*(?:Login Data|Local Extension Settings)|(?:BraveSoftware|MetaMask|Exodus|Phantom|Electrum)\\?(?:wallet|Local Extension Settings))/gi,
    excludeFileFilter: /\.(?:md|mdx|txt)$/i,
    skipInComments: true,
  },
];
