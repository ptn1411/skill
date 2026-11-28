#!/usr/bin/env python3
"""Portable scanner for Windows disk cleanup candidates.

Default behavior is read-only. Use --clean-project-caches --delete PATH --yes
to delete selected regenerable project folders discovered by scan_project_caches().
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path


MB = 1024**2
GB = 1024**3


def format_size(size: int) -> str:
    if size >= GB:
        return f"{size / GB:.2f} GB"
    return f"{size / MB:.2f} MB"


def dir_size(path: Path) -> int:
    total = 0
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                    elif entry.is_dir(follow_symlinks=False):
                        total += dir_size(Path(entry.path))
                except OSError:
                    continue
    except OSError:
        return total
    return total


def make_entry(category: str, path: Path, size: int, removable: bool, reason: str) -> dict:
    return {
        "category": category,
        "path": str(path),
        "size": size,
        "size_human": format_size(size),
        "removable": removable,
        "reason": reason,
    }


def existing(paths) -> list[Path]:
    return [Path(path) for path in paths if Path(path).exists()]


def has_any(path: Path, names: tuple[str, ...]) -> bool:
    return any((path / name).exists() for name in names)


def has_project_file(path: Path, suffixes: tuple[str, ...]) -> bool:
    try:
        return any(child.is_file() and child.name.endswith(suffixes) for child in path.iterdir())
    except OSError:
        return False


def default_project_roots(home: Path) -> list[Path]:
    return existing(
        [
            home / "code",
            home / "Documents",
            home / "workspace",
            home / "projects",
            home / "source",
            home / ".openclaw" / "workspace",
        ]
    )


def scan_project_caches(roots: list[Path], min_bytes: int) -> list[dict]:
    skip = {".git", ".vscode", ".idea", ".hg", ".svn"}
    cache_names = {"venv", ".venv", "__pycache__", "env", ".env"}
    results: list[dict] = []

    def visit(base: Path):
        try:
            with os.scandir(base) as entries:
                for entry in entries:
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        name = entry.name
                        path = Path(entry.path)
                        if name in skip:
                            continue

                        item = None
                        if name == "node_modules":
                            size = dir_size(path)
                            item = make_entry(
                                "Node.js node_modules",
                                path,
                                size,
                                True,
                                "Regenerable with npm/yarn/pnpm install.",
                            )
                        elif name == "target" and (path.parent / "Cargo.toml").exists():
                            size = dir_size(path)
                            item = make_entry(
                                "Rust target cache",
                                path,
                                size,
                                True,
                                "Regenerable Rust build output.",
                            )
                        elif name == "target" and (path.parent / "pom.xml").exists():
                            size = dir_size(path)
                            item = make_entry(
                                "Java/Maven target output",
                                path,
                                size,
                                True,
                                "Regenerable with Maven build commands.",
                            )
                        elif name == "build" and has_any(path.parent, ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")):
                            size = dir_size(path)
                            item = make_entry(
                                "Java/Gradle build output",
                                path,
                                size,
                                True,
                                "Regenerable with Gradle build commands.",
                            )
                        elif name in {"bin", "obj"} and has_project_file(path.parent, (".csproj", ".fsproj", ".vbproj")):
                            size = dir_size(path)
                            item = make_entry(
                                ".NET build output",
                                path,
                                size,
                                True,
                                "Regenerable .NET build output.",
                            )
                        elif name == "vendor" and (path.parent / "composer.json").exists():
                            size = dir_size(path)
                            item = make_entry(
                                "PHP Composer vendor",
                                path,
                                size,
                                True,
                                "Regenerable with composer install.",
                            )
                        elif name == "bundle" and path.parent.name == "vendor" and has_any(path.parent.parent, ("Gemfile", "gems.rb")):
                            size = dir_size(path)
                            item = make_entry(
                                "Ruby bundled gems",
                                path,
                                size,
                                True,
                                "Regenerable with bundle install.",
                            )
                        elif name == ".dart_tool" and (path.parent / "pubspec.yaml").exists():
                            size = dir_size(path)
                            item = make_entry(
                                "Dart/Flutter tool cache",
                                path,
                                size,
                                True,
                                "Regenerable with dart pub get or flutter pub get.",
                            )
                        elif name in {".pub-cache", ".gradle"}:
                            size = dir_size(path)
                            item = make_entry(
                                "Project package cache",
                                path,
                                size,
                                True,
                                "Regenerable project-local package cache.",
                            )
                        elif name in {"_build", "deps"} and (path.parent / "mix.exs").exists():
                            size = dir_size(path)
                            item = make_entry(
                                "Elixir build output",
                                path,
                                size,
                                True,
                                "Regenerable with mix deps.get and mix compile.",
                            )
                        elif (name.startswith("cmake-build") or name in {"build", "out"}) and has_any(path.parent, ("CMakeLists.txt",)):
                            size = dir_size(path)
                            item = make_entry(
                                "C/C++ CMake build output",
                                path,
                                size,
                                True,
                                "Regenerable CMake build directory.",
                            )
                        elif name in cache_names:
                            size = dir_size(path)
                            item = make_entry(
                                "Python environment/cache",
                                path,
                                size,
                                name == "__pycache__",
                                "Review virtual environments before deleting; __pycache__ is safe.",
                            )

                        if item:
                            if item["size"] >= min_bytes:
                                results.append(item)
                            continue

                        visit(path)
                    except OSError:
                        continue
        except OSError:
            return

    for root in roots:
        if root.exists():
            visit(root)

    return sorted(results, key=lambda item: item["size"], reverse=True)


def known_dev_cache_paths(home: Path) -> list[tuple[str, Path, str]]:
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    roaming = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    return [
        ("Rust Cargo", home / ".cargo", "Rust toolchain package cache."),
        ("Rustup", home / ".rustup", "Rust toolchain installations."),
        ("Go Mod Cache", home / "go" / "pkg" / "mod", "Go module cache."),
        ("Go Build Cache", local / "go-build", "Regenerable Go build cache."),
        ("npm Cache", local / "npm-cache", "Regenerable npm cache."),
        ("Yarn Cache", local / "Yarn" / "Cache", "Regenerable Yarn cache."),
        ("pnpm Store", local / "pnpm" / "store", "Shared pnpm package store."),
        ("pip Cache", local / "pip" / "Cache", "Regenerable pip cache."),
        ("Poetry Cache", local / "pypoetry" / "Cache", "Regenerable Poetry cache."),
        ("Cypress Cache", local / "Cypress", "Regenerable Cypress binary cache."),
        ("Playwright Cache", local / "ms-playwright", "Regenerable Playwright browser cache."),
        ("JetBrains Local", local / "JetBrains", "IDE caches and indexes; review first."),
        ("JetBrains Roaming", roaming / "JetBrains", "IDE settings and caches; review first."),
        ("VS Code Roaming", roaming / "Code", "VS Code data; review before deleting."),
    ]


def scan_named_paths(items: list[tuple[str, Path, str]], min_bytes: int, removable: bool = False) -> list[dict]:
    results = []
    for category, path, reason in items:
        if not path.exists():
            continue
        size = dir_size(path) if path.is_dir() else path.stat().st_size
        if size >= min_bytes:
            results.append(make_entry(category, path, size, removable, reason))
    return sorted(results, key=lambda item: item["size"], reverse=True)


def scan_apps(home: Path, min_bytes: int, top: int) -> list[dict]:
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    roaming = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    parents = existing(
        [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            local,
            roaming,
            home / "AppData" / "LocalLow",
            local / "Programs",
        ]
    )
    skip = {
        "Packages",
        "Microsoft",
        "Windows",
        "Docker",
        "Yarn",
        "npm-cache",
        "pnpm",
        "pip",
        "go-build",
    }
    results = []
    for parent in parents:
        try:
            with os.scandir(parent) as entries:
                for entry in entries:
                    if not entry.is_dir(follow_symlinks=False) or entry.name in skip:
                        continue
                    path = Path(entry.path)
                    size = dir_size(path)
                    if size >= min_bytes:
                        results.append(
                            make_entry(
                                "Application folder",
                                path,
                                size,
                                False,
                                "Large application data; uninstall or clean through the app when possible.",
                            )
                        )
        except OSError:
            continue
    return sorted(results, key=lambda item: item["size"], reverse=True)[:top]


def scan_user_files(home: Path, min_bytes: int, top: int) -> list[dict]:
    roots = existing([home / "Downloads", home / "Documents", home / "Desktop", home / "Videos"])
    results = []
    skip_parts = {"AppData", "node_modules", "target", ".git"}
    for root in roots:
        for current, dirs, files in os.walk(root):
            dirs[:] = [name for name in dirs if name not in skip_parts]
            for file_name in files:
                path = Path(current) / file_name
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if size >= min_bytes:
                    results.append(
                        make_entry(
                            "Large user file",
                            path,
                            size,
                            False,
                            "Personal file; never delete without explicit user choice.",
                        )
                    )
    return sorted(results, key=lambda item: item["size"], reverse=True)[:top]


def scan_wsl(home: Path, min_bytes: int) -> list[dict]:
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    roots = existing([local / "Packages", local / "Docker" / "wsl", local / "wsl"])
    results = []
    for root in roots:
        for current, _, files in os.walk(root):
            for file_name in files:
                if not file_name.lower().endswith(".vhdx"):
                    continue
                path = Path(current) / file_name
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if size >= min_bytes:
                    results.append(
                        make_entry(
                            "WSL/Docker virtual disk",
                            path,
                            size,
                            False,
                            "Compact or prune using WSL/Docker tools; do not delete blindly.",
                        )
                    )
    return sorted(results, key=lambda item: item["size"], reverse=True)


def scan_laragon(min_bytes: int) -> list[dict]:
    candidates = existing([r"C:\App\laragon", r"C:\laragon"])
    results = []
    for base in candidates:
        try:
            with os.scandir(base) as entries:
                for entry in entries:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    path = Path(entry.path)
                    size = dir_size(path)
                    if size >= min_bytes:
                        results.append(
                            make_entry(
                                "Laragon folder",
                                path,
                                size,
                                False,
                                "Review database, tmp, bin, and www contents before cleanup.",
                            )
                        )
        except OSError:
            continue
    return sorted(results, key=lambda item: item["size"], reverse=True)


def normalize_path(path: Path) -> str:
    try:
        return str(path.expanduser().resolve()).casefold()
    except OSError:
        return str(path.expanduser()).casefold()


def clean_project_caches(entries: list[dict], execute: bool, selected_paths: list[Path] | None = None) -> list[dict]:
    selected = None
    if selected_paths is not None:
        selected = {normalize_path(path) for path in selected_paths}

    outcomes = []
    for item in entries:
        status = "skipped"
        error = ""
        path = Path(item["path"])
        if selected is not None and normalize_path(path) not in selected:
            status = "not-selected"
        elif not item.get("removable"):
            status = "not-removable"
        elif not execute:
            status = "dry-run"
        else:
            try:
                shutil.rmtree(path)
                status = "deleted"
            except OSError as exc:
                status = "error"
                error = str(exc)
        outcomes.append({**item, "status": status, "error": error})
    return outcomes


def print_entries(title: str, entries: list[dict], top: int | None = None):
    print(f"\n--- {title} ---")
    selected = entries if top is None else entries[:top]
    if not selected:
        print("No matching entries found.")
        return
    for item in selected:
        marker = "removable" if item["removable"] else "review"
        print(f"{item['size_human']} [{marker}] {item['category']}: {item['path']}")
        print(f"  {item['reason']}")


def collect(args) -> dict[str, list[dict]]:
    home = Path(args.home).expanduser().resolve()
    min_bytes = int(args.min_mb * MB)
    roots = [Path(root).expanduser().resolve() for root in args.project_root] if args.project_root else default_project_roots(home)

    data: dict[str, list[dict]] = {}
    if args.mode in {"all", "profile"}:
        data["profile"] = scan_named_paths(
            [(path.name, path, "Top-level user profile folder.") for path in existing([home / name for name in os.listdir(home)] if home.exists() else [])],
            min_bytes,
        )
    if args.mode in {"all", "dev-caches"}:
        data["dev_caches"] = scan_named_paths(known_dev_cache_paths(home), min_bytes)
    if args.mode in {"all", "project-caches"}:
        data["project_caches"] = scan_project_caches(roots, min_bytes)
    if args.mode in {"all", "apps"}:
        data["apps"] = scan_apps(home, min_bytes, args.top)
    if args.mode in {"all", "user-files"}:
        data["user_files"] = scan_user_files(home, min_bytes, args.top)
    if args.mode in {"all", "wsl"}:
        data["wsl"] = scan_wsl(home, min_bytes)
    if args.mode in {"all", "laragon"}:
        data["laragon"] = scan_laragon(min_bytes)
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan Windows disk cleanup candidates.")
    parser.add_argument(
        "--mode",
        choices=["all", "profile", "dev-caches", "project-caches", "apps", "user-files", "wsl", "laragon"],
        default="all",
    )
    parser.add_argument("--home", default=str(Path.home()), help="User home directory to scan.")
    parser.add_argument("--project-root", action="append", default=[], help="Project root to scan; repeatable.")
    parser.add_argument("--min-mb", type=float, default=100.0, help="Minimum item size to report.")
    parser.add_argument("--top", type=int, default=20, help="Maximum entries for broad scans.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--clean-project-caches", action="store_true", help="Delete removable project caches.")
    parser.add_argument(
        "--delete",
        action="append",
        default=[],
        help="Specific scanned project cache path to delete; repeatable and required with --yes.",
    )
    parser.add_argument("--yes", action="store_true", help="Required with --clean-project-caches to actually delete.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    data = collect(args)

    if args.clean_project_caches:
        if args.yes and not args.delete:
            print("Refusing to delete without at least one explicit --delete PATH selection.", file=sys.stderr)
            return 2
        entries = data.get("project_caches")
        if entries is None:
            home = Path(args.home).expanduser().resolve()
            roots = [Path(root).expanduser().resolve() for root in args.project_root] if args.project_root else default_project_roots(home)
            entries = scan_project_caches(roots, int(args.min_mb * MB))
        selected_paths = [Path(path) for path in args.delete] if args.delete else None
        data["cleanup"] = clean_project_caches(entries, execute=args.yes, selected_paths=selected_paths)

    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    for key, entries in data.items():
        print_entries(key.replace("_", " ").title(), entries, args.top)

    if args.clean_project_caches and not args.yes:
        print("\nDry-run only. Re-run with --clean-project-caches --yes to delete removable project caches.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
