# DevSecure Code

**100% local supply-chain malware guard, secret scanner, and verifiable client delivery report generator for VS Code.**

Built for freelancers, contractors, and teams who inspect untrusted client repositories (e.g., Fiverr, Upwork, OSS) and deliver NDA-compliant production code.

---

## Key Capabilities

### 1. Malware & Supply-Chain Protection (Restricted Mode Supported)
Works immediately even when opening untrusted folders in **VS Code Restricted Mode**:
- Detects weaponized `.vscode/tasks.json` (`"runOn": "folderOpen"`).
- Flags dangerous `package.json` lifecycle hooks (`preinstall`, `install`, `postinstall`), trojanized scripts (`dev`, `start`, `build`), and external `.tgz` / `git+http` dependencies.
- Catches obfuscated droppers (`eval` / `Function` / `vm` with `Buffer.from` / `atob`, `_0x` obfuscation, `curl | sh`, encoded PowerShell) and host credential/wallet access (`.ssh`, `.aws`, `.npmrc`, browser/wallet stores).
- **Offline `node_modules` Hook Audit:** Inspect installed packages after running `npm install --ignore-scripts`.
- **Optional Online Malware Check (OSV.dev):** Opt-in lookup against `api.osv.dev` to detect known malicious npm packages (`MAL-*`).

### 2. Credential & Code Security Auditing
- Detects leaked keys (AWS, Stripe, GitHub, OpenAI, Anthropic, Slack, SendGrid, Google/Firebase, Supabase `service_role` JWTs, private keys, DB URIs, `.env` secrets) with Shannon entropy and placeholder filtering.
- Catches high-impact web security risks (`VITE_*SECRET` / `NEXT_PUBLIC_*SECRET` bundle leaks, SQL template interpolation, `eval`, command injection, hardcoded JWT secrets, insecure CORS, DOM XSS).
- Respects `.gitignore` by default while always checking critical execution configs (`.vscode/tasks.json`, `package.json`).

### 3. Verifiable Client Delivery Reports
- Generates self-contained **HTML Security Certificates** (print/PDF-ready with collapsible details) and **Markdown** reports.
- Includes per-file SHA-256 digests, tamper-evident `integrityHash`, and studio/client branding via VS Code Settings or `.secrules`.

---

## Quick Actions

Click **`DevSecure`** in the bottom-right status bar or open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`):

- `DevSecure: Quick Actions Menu`
- `DevSecure: Scan Workspace`
- `DevSecure: Generate Delivery Report`
- `DevSecure: Check Dependencies Online (OSV.dev)`
- `DevSecure: Audit node_modules Install Hooks (Local)`
- `DevSecure: Manage .secrules (Ignore Paths, Rules & Gate)`
- `DevSecure: Open / Create .secrules File`

---

## Privacy & Data Handling Policy

- **100% Local by Default:** All file scanning, entropy analysis, JWT payload inspection, and report generation run locally in volatile memory on your machine. Source code, secrets, `.env` files, and file paths are **never** uploaded, stored remotely, or sent as telemetry.
- **Opt-In Online Dependency Check (`devsecure.enableOnlineMalwareCheck`):** Disabled by default (`false`). Only when you explicitly enable it or run **`DevSecure: Check Dependencies Online (OSV.dev)`**, the extension sends **only** public npm package names (and resolved versions when available) to `https://api.osv.dev/v1/querybatch`. No source code or credentials leave your workstation.

---

## Project Governance (`.secrules`)

Use **`DevSecure: Manage .secrules`** from the Status Bar menu or **Quick Fixes (`Ctrl+.`)** on any secret/vulnerability diagnostic to ignore files/folders or toggle rules without editing JSON manually. Raw `.secrules` editing also includes built-in JSON Schema autocomplete and validation.

```json
{
  "ignorePaths": ["scripts/**", "e2e/**"],
  "disabledRules": [],
  "failOnSeverity": "high",
  "report": {
    "clientName": "Acme Corp",
    "projectLabel": "Client Web App",
    "deliveryNotes": "Pre-release local security audit"
  }
}
```
