# Publishing DevSecure Code

Follow these steps when you are ready to publish publicly to the **VS Code Marketplace** and **Open VSX** (for Cursor, Windsurf, Antigravity, VSCodium, etc.).

## 1. Set Your Real Publisher & Repository

Update `packages/vscode-extension/package.json`:

- `"publisher"`: replace `"devsecure"` with your Marketplace publisher ID.
- `"repository.url"`: replace `"https://github.com/devsecure/devsecure-code"` with your real GitHub repository URL.

## 2. Build, Test, and Package Locally

```powershell
npm test
npm run build
npm --workspace=devsecure-vscode run typecheck
Push-Location packages/vscode-extension
npx --yes @vscode/vsce package --no-dependencies
Pop-Location
```

This outputs `packages/vscode-extension/devsecure-vscode-<version>.vsix`.

## 3. Publish to Visual Studio Marketplace (VS Code)

Option A — Web Portal (fastest, no PAT needed):
1. Create a publisher at https://marketplace.visualstudio.com/manage.
2. Click **New extension → Visual Studio Code** and upload `devsecure-vscode-<version>.vsix`.

Option B — CLI:
```powershell
Push-Location packages/vscode-extension
npx --yes @vscode/vsce publish --no-dependencies -p <YOUR_AZURE_DEVOPS_PAT>
Pop-Location
```

## 4. Publish to Open VSX (Cursor, Windsurf, Antigravity, VSCodium)

1. Sign in at https://open-vsx.org with GitHub and create a namespace matching your `"publisher"` ID.
2. Generate an access token and run:

```powershell
Push-Location packages/vscode-extension
npx --yes ovsx publish devsecure-vscode-0.1.0.vsix -p <YOUR_OPEN_VSX_TOKEN>
Pop-Location
```

## 5. Push to GitHub

```powershell
git remote add origin https://github.com/<your-user>/<your-repo>.git
git push -u origin main
```

GitHub Actions (`.github/workflows/ci.yml`) will automatically run all tests, typecheck, and build the `.vsix` artifact on every push.
