---
name: electron-builder-repacker
description: "Use when repackaging an owned or authorized Electron source tree back into app.asar and staging app.asar.unpacked resources to verify source-level security fixes, hardening patches, or local test harnesses."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# Electron Builder Repacker

## Purpose

Rebuild an owned or authorized Electron source directory into a valid `app.asar`
archive and stage `app.asar.unpacked` native modules to verify defensive
remediations (such as enabling `contextIsolation`, tightening `preload.js`, or
removing hardcoded secrets) in an isolated test environment.

Operates strictly under [MASTER_POLICY.md](../MASTER_POLICY.md): never use this
skill to remove licensing, weaken authentication/integrity checks, or distribute
unauthorized modified binaries.

## Workflow

1. Apply authorized defensive fixes to the unpacked source copy (from `electron-builder-unpacker`).
2. Repack and stage resources into a separate output folder:

```powershell
python electron-builder-repacker\scripts\repack_electron_builder.py output\electron-unpacked\app_asar --out output\repacked-release
```

```bash
python electron-builder-repacker/scripts/repack_electron_builder.py output/electron-unpacked/app_asar --out output/repacked-release
```

3. Verify the rebuilt archive with `electron-builder-unpacker` or your isolated QA harness.

## Outputs

- `resources/app.asar` — rebuilt ASAR archive
- `resources/app.asar.unpacked/` — staged native modules when present
- `repack_manifest.json` — build summary and file count

## Anti-Patterns

- Do not overwrite the original artifact before recording its SHA-256 hash and backing it up.
- Do not repackage applications to weaken license, entitlement, or integrity controls (`MASTER_POLICY.md` §2).
