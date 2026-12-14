# Changelog

## 0.1.0

- Initial release with `@devsecure/core` IDE-agnostic security engine.
- Supply-chain & malware guard (Restricted Mode supported): `.vscode/tasks.json` auto-run detection, `package.json` lifecycle & dangerous script checks, obfuscated dropper detection, host credential/wallet access alerts, local `node_modules` hook auditing, and opt-in OSV.dev (`MAL-*`) lookups.
- Real-time VS Code diagnostics, status bar quick actions menu, interactive `.secrules` manager, 1-click Quick Fixes (`devsecure-ignore`, ignore file/folder, disable rule), and `.secrules` JSON Schema validation.
- Local HTML Security Certificates and Markdown Delivery Audit Reports with SHA-256 file manifests and branding.
