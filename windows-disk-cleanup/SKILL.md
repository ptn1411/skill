---
name: windows-disk-cleanup
description: Use when a user wants an AI CLI to inspect Windows disk usage, find large developer caches, locate project build artifacts across common programming languages, review AppData/Program Files growth, inspect WSL/Docker VHDX files, or safely clean regenerable folders such as node_modules, Rust target, Java/.NET build output, and Python caches.
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# Windows Disk Cleanup

## Overview

Use this skill to turn ad hoc Windows cleanup scripts into a safe, repeatable disk audit workflow. The required flow is: scan, report, recommend, ask the user what to delete, then delete only the selected paths.

The skill is portable across Windows machines because it uses the current user's home directory and environment variables rather than a fixed username.

## Core Rules

1. Do not hardcode a username. Use `Path.home()`, `%LOCALAPPDATA%`, `%APPDATA%`, `%ProgramFiles%`, and user-provided roots.
2. Scan first. Report sizes, paths, risk level, and recommendation before proposing deletion.
3. Treat personal files, application folders, browser data, IDE settings, WSL/Docker `.vhdx`, and Laragon databases as review-only.
4. Only auto-clean regenerable project artifacts that are tied to recognizable project manifests.
5. For virtualenv folders (`venv`, `.venv`, `env`, `.env`), recommend review; do not delete by default because they may contain local configuration.
6. Do not run a real delete after a scan. Ask the user which numbered items or exact paths to delete.
7. Use `--delete PATH` for each approved path. `--yes` without explicit `--delete PATH` must be treated as unsafe.

## Quick Start

Run the bundled tool from this skill folder:

```bash
python scripts/disk_cleanup_tool.py --mode all --min-mb 200
```

For machine-readable output:

```bash
python scripts/disk_cleanup_tool.py --mode project-caches --json
```

For a dry-run cleanup preview after reporting recommendations:

```bash
python scripts/disk_cleanup_tool.py --mode project-caches --clean-project-caches
```

Only after the user chooses exact paths:

```bash
python scripts/disk_cleanup_tool.py --mode project-caches --clean-project-caches --delete C:\path\to\node_modules --yes
```

## Scan Modes

| Mode | Use for | Cleanup stance |
| --- | --- | --- |
| `profile` | Top-level folders under the current user profile | Review only |
| `dev-caches` | npm, pnpm, Yarn, pip, Poetry, Go, Rust, Cypress, Playwright, IDE caches | Usually use vendor tools or manual review |
| `project-caches` | Generated code/build folders for JavaScript, Rust, Python, Java, .NET, PHP, Ruby, Dart/Flutter, Elixir, and CMake projects | Some entries are removable |
| `apps` | Large Program Files and AppData application folders | Review/uninstall only |
| `user-files` | Large files in Downloads/Documents/Desktop/Videos | User decision only |
| `wsl` | WSL/Docker `.vhdx` disk images | Compact/prune, never blind delete |
| `laragon` | Laragon folder sizes | Review databases/tmp/bin/www separately |
| `all` | Broad audit | Summarize by risk |

Use `--project-root PATH` repeatedly when the user has known code folders. Without it, the tool checks common roots such as `~/code`, `~/Documents`, `~/workspace`, `~/projects`, `~/source`, and `~/.openclaw/workspace`.

## Supported Project Artifacts

The scanner recognizes these generated folders when project files nearby make the match specific:

- JavaScript/TypeScript: `node_modules`
- Rust: `target` next to `Cargo.toml`
- Python: `__pycache__`; `venv`, `.venv`, `env`, `.env` are review-first
- Java/Gradle: `build` next to Gradle files
- Java/Maven: `target` next to `pom.xml`
- .NET: `bin`, `obj` next to `.csproj`, `.fsproj`, or `.vbproj`
- PHP Composer: `vendor` next to `composer.json`
- Ruby Bundler: `vendor/bundle` next to `Gemfile`
- Dart/Flutter: `.dart_tool` next to `pubspec.yaml`
- Elixir: `_build`, `deps` next to `mix.exs`
- C/C++ CMake: `cmake-build-*`, `build`, `out` next to `CMakeLists.txt`

## Cleanup Workflow

1. Run a scan with an appropriate `--mode` and `--min-mb`.
2. Produce a short report with numbered items: size, path, category, risk, and recommendation.
3. Group findings into `recommended to delete`, `optional`, and `do not delete directly`.
4. Ask the user which numbered items or exact paths to delete. Do not infer consent from the original cleanup request.
5. Run dry-run cleanup for the selected paths if useful.
6. Delete only selected paths using one `--delete PATH` flag per approved path plus `--yes`.
7. Re-scan the same mode and report before/after space.

Example selection command:

```bash
python scripts/disk_cleanup_tool.py --mode project-caches --project-root C:\Users\me\code --clean-project-caches --delete C:\Users\me\code\app\node_modules --delete C:\Users\me\code\lib\target --yes
```

## Common Commands

```bash
# Fast project cache audit
python scripts/disk_cleanup_tool.py --mode project-caches --min-mb 50

# Scan a specific repo/workspace
python scripts/disk_cleanup_tool.py --mode project-caches --project-root C:\Users\me\code --min-mb 20

# Find WSL and Docker virtual disks
python scripts/disk_cleanup_tool.py --mode wsl --min-mb 500

# Find large application folders
python scripts/disk_cleanup_tool.py --mode apps --top 30 --min-mb 250
```

## AI CLI Portability

This folder is self-contained: `SKILL.md` is the agent instruction file, `scripts/disk_cleanup_tool.py` is the executable scanner, and `references/cli-adapters.md` explains common loading patterns for Codex, Claude Code, Gemini CLI, and generic agents. If a CLI has no native skill system, point it at this `SKILL.md` and tell it to run the bundled script instead of rewriting cleanup code.
