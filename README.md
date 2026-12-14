# DevSecure Code

100% local static security & secret scanner for IDEs, paired with tamper-evident client delivery audit reports.

## Architecture (Hexagonal / Clean)

- `packages/core` (`@devsecure/core`): IDE-agnostic domain & scanning engine in pure TypeScript (regex + Shannon entropy + placeholder filtering + `.secrules` parser + SHA-256 report generator). Zero dependencies on `vscode` or Node-specific crypto APIs, ready to reuse in future LSP servers or browser extensions.
- `packages/vscode-extension` (`devsecure-vscode`): Thin VS Code adapter mapping core findings to native diagnostics, Quick Fixes (`CodeActionProvider`), `.secrules` live watching, and delivery report commands.

## Project Configuration (`.secrules` or `.secrules.json`)

```json
{
  "ignorePaths": ["tests/**", "**/*.spec.*", "**/*.test.*"],
  "disabledRules": [],
  "failOnSeverity": "high",
  "customRules": [
    {
      "id": "CUSTOM-FLAG",
      "title": "Staging auth bypass enabled",
      "category": "vulnerability",
      "severity": "medium",
      "pattern": "STAGING_BYPASS_AUTH\\s*=\\s*true"
    }
  ]
}
```

Line-level suppression is also supported via comments: `// devsecure-ignore SEC-RULE-ID` or `# devsecure-ignore`. Any disabled rules or custom rules are explicitly disclosed in the generated Delivery Audit Report.

## Scripts

```bash
npm install
npm test
npm run build
```

## Run in VS Code

Open this repository in VS Code and press `F5` (uses `.vscode/launch.json` to start an Extension Development Host).
