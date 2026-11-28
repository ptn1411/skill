---
name: electron-builder-unpacker
description: "Use when unpacking owned or authorized Electron Builder application directories or app.asar archives to recover readable source structure, native app.asar.unpacked modules, and update metadata (app-update.yml, latest.yml) for offline security audit."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# Electron Builder Unpacker

## Purpose

Extract `app.asar` archives, `app.asar.unpacked` native resources, and update
configuration metadata from owned or authorized Electron distributions into an
isolated directory for static audit (`electron-app-analyzer`).

## Workflow

1. Record the original artifact SHA-256 hash and unpack into a separate output directory (never overwrite the original installation):

```powershell
python electron-builder-unpacker\scripts\unpack_electron_builder.py "C:\path\to\owned-app" --out output\electron-unpacked
```

```bash
python electron-builder-unpacker/scripts/unpack_electron_builder.py /path/to/owned-app --out output/electron-unpacked
```

2. Review `unpack_manifest.json` for extracted `app.asar` paths, `app.asar.unpacked` native binaries, and `app-update.yml` / `latest.yml`.
3. Chain directly into `electron-app-analyzer` and `sbom-supply-chain-auditor`.

## Outputs

- `app_asar/` — extracted JavaScript, HTML, CSS, and `package.json` tree
- `app.asar.unpacked/` — copied native `.node` addons and unpacked resources
- `update_metadata/` — copied `app-update.yml` / `latest.yml` manifests
- `unpack_manifest.json` — extraction inventory

## Anti-Patterns

- Never unpack directly over the live application directory; always extract into an isolated `--out` path.
- Never execute extracted scripts or binaries on the host before static inspection.
