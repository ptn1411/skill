#!/usr/bin/env python3
"""
link_skills.py — Junction every workspace skill into each config skills root.

Safety notes (a previous version deleted the whole workspace — do not regress):
  * NEVER call .resolve() on the destination path: resolving a path that is
    already a junction follows it back to the workspace, so a later delete would
    target the workspace itself. Build dest with plain path division.
  * NEVER use shutil.rmtree on the destination: rmtree FOLLOWS directory
    junctions and would delete the link target's contents (the workspace).
    Remove a junction with os.rmdir (unlinks the junction only).
  * Hard guard: refuse to remove anything whose real path is the workspace or
    lives inside it.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[1]
USER_HOME = Path.home()

# Link skills into every config root below.
CONFIG_ROOTS = [
    USER_HOME / ".gemini" / "config" / "skills",
    USER_HOME / ".gemini" / "skills",
    USER_HOME / ".claude" / "skills",
    # Cline reads global skills from ~/.agents/skills and ~/.cline/skills
    USER_HOME / ".agents" / "skills",
    USER_HOME / ".codex" / "skills",
    USER_HOME / ".cline" / "skills",
    USER_HOME / ".copilot" / "skills",
]

# Command Code reads user skills from ~/.commandcode/skills (native) and
# ~/.agents/skills (compat). Its native root gets a full mirror of the Gemini
# skill set so both agents share the same skills.
COMMANDCODE_SKILLS = USER_HOME / ".commandcode" / "skills"
# Source of truth for the Gemini skill set — a superset of the repo list above
# (it also carries skills that live only in Gemini, e.g. gpm-automate).
GEMINI_SKILLS_SOURCE = USER_HOME / ".gemini" / "config" / "skills"

# List of skills to link from the workspace to the global config skills folder
skills_to_link = [
    # (source_in_workspace, target_in_config)
    (".", "authorized-artifact-auditor"), # The main/root skill (authorized-artifact-auditor)
    ("antigravity-kit/pentest-script-generator", "pentest-script-generator"), # Pentest script generator skill
    ("android-apk-pentester", "android-apk-pentester"),
    ("anti-debugging-techniques", "anti-debugging-techniques"),
    ("api-security-tester", "api-security-tester"),
    ("binary-identifier", "binary-identifier"),
    ("binary-patcher", "binary-patcher"),
    ("binary-protection-bypass", "binary-protection-bypass"),
    ("container-cloud-auditor", "container-cloud-auditor"),
    ("dotnet-decompiler", "dotnet-decompiler"),
    ("dotnet-keygen", "dotnet-keygen"),
    ("dotnet-patcher", "dotnet-patcher"),
    ("electron-app-analyzer", "electron-app-analyzer"),
    ("electron-builder-repacker", "electron-builder-repacker"),
    ("electron-builder-unpacker", "electron-builder-unpacker"),
    ("frida-hooker", "frida-hooker"),
    ("ida-nuitka-reconstructor", "ida-nuitka-reconstructor"),
    ("java-decompiler", "java-decompiler"),
    ("javascript-deobfuscator", "javascript-deobfuscator"),
    ("master-unlock", "master-unlock"),
    ("memory-dumper", "memory-dumper"),
    ("network-interceptor", "network-interceptor"),
    ("network-scanner", "network-scanner"),
    ("windows-log-hunter", "windows-log-hunter"),
    ("web-app-scanner", "web-app-scanner"),
    ("web-logic-auditor", "web-logic-auditor"),
    ("license-robustness-audit", "license-robustness-audit"),
    ("nuitka-decryptor", "nuitka-decryptor"),
    ("orchestrator-plugin-sdk", "orchestrator-plugin-sdk"),
    ("pyinstaller-unpacker", "pyinstaller-unpacker"),
    ("rust-binary-analyzer", "rust-binary-analyzer"),
    ("sbom-supply-chain-auditor", "sbom-supply-chain-auditor"),
    ("searching-exploit-db", "searching-exploit-db"),
    ("symbolic-execution-tools", "symbolic-execution-tools"),
    ("tauri-unpacker", "tauri-unpacker"),
    ("vm-and-bytecode-reverse", "vm-and-bytecode-reverse"),
    ("vulnerability-lookup", "vulnerability-lookup"),
    ("windows-disk-cleanup", "windows-disk-cleanup"),
    ("writerpro-pentest", "writerpro-pentest"),
]


def is_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(isjunction and isjunction(str(path)))


def _protects_workspace(dest_path: Path) -> bool:
    """True if dest's REAL location is the workspace or inside it — never delete that."""
    try:
        real = Path(os.path.realpath(str(dest_path)))
    except Exception:
        return False
    return real == WORKSPACE or WORKSPACE in real.parents


def remove_dest(dest_path: Path) -> None:
    """Remove an existing destination safely. Junctions are unlinked (never
    recursed into); real directories are removed with rmdir /s /q."""
    if is_junction(dest_path):
        # Unlink the junction ONLY. os.rmdir removes the reparse point without
        # touching the target's contents.
        try:
            os.rmdir(str(dest_path))
        except OSError:
            # rmdir (no /s) also removes a junction link only.
            subprocess.run(["cmd", "/c", "rmdir", "/q", str(dest_path)], check=True)
        return

    # Real directory/file. Guard against a resolved workspace path before /s delete.
    if _protects_workspace(dest_path):
        raise RuntimeError(f"refusing to recursively delete workspace-backed path: {dest_path}")
    subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(dest_path)], check=True)


def install_skill(src_path: Path, dest_path: Path, mode: str, root_skill: bool = False) -> bool:
    """Install a single skill at dest_path (copy or junction). Returns True on failure."""
    if dest_path.exists() or dest_path.is_symlink() or is_junction(dest_path):
        print(f"    - Removing existing: {dest_path}")
        try:
            remove_dest(dest_path)
        except Exception as ex:
            print(f"    [!] Error removing: {ex}")
            return True

    if mode == "junction":
        print(f"    - Creating junction: {src_path} -> {dest_path}")
        try:
            subprocess.run(["cmd", "/c", "mklink", "/J", str(dest_path), str(src_path)], check=True)
            print("    [+] Linked successfully.")
        except Exception as e:
            print(f"    [!] Junction creation failed: {e}")
            return True
        return False

    print(f"    - Copying directory: {src_path} -> {dest_path}")
    try:
        if root_skill:
            dest_path.mkdir(parents=True, exist_ok=True)
            # Copy root files
            for root_file in ["SKILL.md", "MASTER_POLICY.md", "AUDIT-METHOD.md", "INSTALL.md", "TOOLS.md", "requirements.txt", "report-schema.json"]:
                f_src = src_path / root_file
                if f_src.is_file():
                    shutil.copy2(f_src, dest_path / root_file)
            # Copy selected root dirs
            for root_dir in ["scripts", "agents", "docs", "tests", "test-sample"]:
                d_src = src_path / root_dir
                if d_src.is_dir():
                    shutil.copytree(d_src, dest_path / root_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copytree(
                src_path,
                dest_path,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git")
            )
        print("    [+] Copied successfully.")
    except Exception as e:
        print(f"    [!] Copy failed: {e}")
        return True
    return False


def sync_into(config_root: Path, mode: str = "copy") -> bool:
    """Sync every listed skill into config_root using either copy or junction."""
    config_root = config_root.resolve()
    if not config_root.exists():
        print(f"[-] Config skills directory not found, skipping: {config_root}")
        return False

    print(f"[+] Syncing skills from {WORKSPACE} to {config_root} (mode={mode})...\n")
    failed = False

    for src_rel, dest_name in skills_to_link:
        src_path = (WORKSPACE / src_rel).resolve()
        # IMPORTANT: do NOT .resolve() dest — that would follow an existing junction
        # back into the workspace and make a later delete target the workspace.
        dest_path = config_root / dest_name

        if not src_path.exists():
            print(f"[-] Source directory {src_rel} does not exist in workspace. Skipping.")
            continue

        print(f"[*] Processing '{dest_name}':")
        failed = install_skill(src_path, dest_path, mode, root_skill=(src_rel == ".")) or failed

    return failed


def mirror_into(config_root: Path, source_root: Path, mode: str = "copy") -> bool:
    """Mirror every skill directory from source_root into config_root.

    Used to give Command Code a full copy of the Gemini skill set, including
    skills that are not part of this repo. The destination is created on demand.
    """
    if not source_root.is_dir():
        print(f"[-] Source skills directory not found, skipping: {source_root}")
        return False

    config_root.mkdir(parents=True, exist_ok=True)
    print(f"[+] Mirroring skills from {source_root} to {config_root} (mode={mode})...\n")

    failed = False
    for src_path in sorted(p for p in source_root.iterdir() if p.is_dir()):
        if not (src_path / "SKILL.md").is_file():
            continue
        print(f"[*] Processing '{src_path.name}':")
        failed = install_skill(src_path, config_root / src_path.name, mode) or failed

    return failed


def main() -> int:
    parser = argparse.ArgumentParser(description="Link or copy skills to config roots.")
    parser.add_argument(
        "--mode",
        choices=["copy", "junction"],
        default="copy",
        help="Mode of installation: 'copy' (real directories, recommended for Antigravity/Gemini on Windows) or 'junction' (mklink /J)",
    )
    args = parser.parse_args()

    if not any(root.exists() for root in CONFIG_ROOTS):
        print("[!] No config skills directory found: "
              + ", ".join(str(r) for r in CONFIG_ROOTS), file=sys.stderr)
        return 1

    failed = False
    for root in CONFIG_ROOTS:
        print(f"\n{'='*70}\n[ROOT] {root}\n{'='*70}")
        failed = sync_into(root, mode=args.mode) or failed

    # Command Code: mirror the full Gemini skill set into its native root.
    print(f"\n{'='*70}\n[ROOT] {COMMANDCODE_SKILLS}\n{'='*70}")
    failed = mirror_into(COMMANDCODE_SKILLS, GEMINI_SKILLS_SOURCE, mode=args.mode) or failed

    if failed:
        print("\n[!] Some skills failed to install. Please check permissions or run from a standard cmd prompt.")
        return 1

    print("\n[+] All skills installed into every config root! Restart/refresh your Gemini, Claude and Command Code sessions.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

