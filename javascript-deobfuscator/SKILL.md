---
name: javascript-deobfuscator
description: "Use when recovering authorized JavaScript/TypeScript source from .js.map sourcemaps, analyzing minified client bundles, decoding obfuscated string literals, and auditing client-side code for exposed endpoints or secret indicators."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, WebFetch, WebSearch
---

# JavaScript Bundle Analyzer & Sourcemap Recovery

## Purpose

Recover readable source structure from owned or authorized `.js.map` sourcemaps
and statically analyze minified/bundled JavaScript for exposed API routes,
client-side security sinks, and redacted secret indicators under
[MASTER_POLICY.md](../MASTER_POLICY.md) and [AUDIT-METHOD.md](../AUDIT-METHOD.md).

## Workflow

1. Recover original source files from a local or authorized sourcemap:

```powershell
python javascript-deobfuscator\scripts\extract_sourcemap.py path\to\app.js.map output\recovered-js
```

2. Analyze bundled or obfuscated JavaScript files statically (redacting any secret-like strings automatically):

```powershell
python javascript-deobfuscator\scripts\analyze_js.py path\to\bundle.js --out output\js-analysis
```

3. Review recovered source with `web-app-scanner/scripts/deploy_audit.py` for client-side XSS sinks and exposed production sourcemaps.

## Outputs

- `recovered-js/` — reconstructed source tree from `sourcesContent`
- `js_analysis.json` — decoded strings, redacted endpoints, and redacted secret indicators

## Anti-Patterns

- Never emit raw tokens, cookies, or API keys in reports; report only file locations and SHA-256 fingerprints (`AUDIT-METHOD.md` §5).
- Do not fetch sourcemaps or probe discovered API endpoints on out-of-scope third-party domains.
