---
name: electron-app-analyzer
description: "Use when auditing an owned or authorized Electron application package or extracted ASAR source tree for BrowserWindow webPreferences, contextIsolation/sandbox posture, preload/IPC exposure, auto-update configurations, and redacted endpoints."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# Electron App Analyzer

## Purpose

Perform static security auditing and architectural triage of owned or authorized
Electron applications (`app.asar` or extracted `main`/`preload`/`renderer` trees)
under [MASTER_POLICY.md](../MASTER_POLICY.md) and [AUDIT-METHOD.md](../AUDIT-METHOD.md).

## Workflow

1. Unpack packaged Electron applications first with `electron-builder-unpacker` if `app.asar` is still archived.
2. Run the static analyzer against the extracted tree or source repository:

```powershell
python electron-app-analyzer\scripts\analyze_electron.py C:\path\to\extracted-app --out output\electron-analysis
```

```bash
python electron-app-analyzer/scripts/analyze_electron.py path/to/extracted-app --out output/electron-analysis
```

3. Inspect high-risk Electron boundaries:
   - `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`
   - `enableRemoteModule: true`, broad `contextBridge.exposeInMainWorld(..., ipcRenderer)`
   - Privileged `ipcMain.handle` / `ipcMain.on` handlers reachable from untrusted renderer content
   - Unvalidated `shell.openExternal()` URL schemes and insecure `app-update.yml` / `latest.yml` channels
4. Promote candidate hits to `confirmed` only after tracing renderer-to-main reachability per `AUDIT-METHOD.md`.

## Outputs

- `electron_analysis.json` — structured package metadata, artifacts, file findings, and redacted endpoints
- `findings.json` — per-file security indicators
- `endpoints.json` — deduplicated, secret-redacted URLs and API routes
- `report.md` — human-readable summary and hardening priorities

## Anti-Patterns

- Never print or persist raw API keys, tokens, or credentials found in bundles; keep values redacted.
- Do not treat `ipcMain.handle` presence alone as an RCE finding without verifying untrusted input reaches a privileged sink.
- Do not probe third-party backend URLs extracted from the bundle unless explicitly in authorized scope.
