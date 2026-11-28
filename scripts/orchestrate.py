#!/usr/bin/env python3
"""
orchestrate.py - Authorized artifact & source repository auditor runtime.

Chains the toolkit's inspection and security auditing sub-skills on an authorized target:

    Phase 1 (Recon)   SHA-256 provenance + binary-identifier
    Phase 2 (Recover) electron-builder-unpacker | nuitka-decryptor | ida-nuitka-reconstructor |
                      dotnet-decompiler | pyinstaller-unpacker | rust/tauri | java | android | js
    Phase 3 (Audit)   electron-app-analyzer + secrets-scan + license-robustness-audit +
                      web deploy_audit + OpenAPI api-security-tester +
                      container-cloud-auditor + sbom-supply-chain-auditor + dynamic offline evidence
    Phase 4 (Report)  aggregate & schema-validate findings.json, write REPORT.md & mission.json

Usage (cross-platform):
    python scripts/orchestrate.py <target> [--out DIR]
    python scripts/orchestrate.py --help
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_aggregator  # noqa: E402
import validate_findings  # noqa: E402


_SKILL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = _SKILL_DIR if (_SKILL_DIR / "binary-identifier").is_dir() else _SKILL_DIR.parent
PYTHON = sys.executable

SOURCE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".cs", ".java", ".kt", ".rs", ".go", ".php", ".rb",
}
WEB_DEPLOY_NAMES = {
    "package.json", "vite.config.js", "vite.config.ts", "next.config.js",
    "next.config.mjs", "webpack.config.js", "angular.json", "vue.config.js",
}
OPENAPI_NAMES = {"openapi.json", "swagger.json"}
SKIP_WALK_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "output"}


# --- Data model --------------------------------------------------------------

@dataclass
class PhaseResult:
    name: str
    skill: str
    command: list[str]
    returncode: int
    stdout_tail: str
    stderr_tail: str
    started_at: str
    duration_s: float
    artifacts: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class MissionReport:
    target: str
    started_at: str
    target_sha256: str = ""
    finished_at: str = ""
    out_dir: str = ""
    fingerprint: dict = field(default_factory=dict)
    phases: list[PhaseResult] = field(default_factory=list)
    deliverables: dict = field(default_factory=dict)
    findings_summary: dict = field(default_factory=dict)


# --- Helpers -----------------------------------------------------------------

def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_repo_files(target: Path):
    if target.is_file():
        yield target
        return
    for p in target.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_WALK_DIRS for part in p.parts):
            continue
        yield p


def run(cmd: list[str], cwd: Path | None = None) -> tuple[int, str, str, float]:
    started = datetime.now(timezone.utc)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd or REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        rc = proc.returncode
        out, err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = 124
        out = exc.stdout or ""
        err = (exc.stderr or "") + "\n[!] timeout after 600s"
    except FileNotFoundError as exc:
        rc = 127
        out = ""
        err = f"[!] command not found: {exc}"
    duration = (datetime.now(timezone.utc) - started).total_seconds()
    return rc, out, err, duration


def tail(text: str, lines: int = 40) -> str:
    return "\n".join(text.splitlines()[-lines:])


def make_phase(name: str, skill: str, cmd: list[str]) -> PhaseResult:
    started = datetime.now(timezone.utc)
    rc, out, err, dur = run(cmd)
    return PhaseResult(
        name=name,
        skill=skill,
        command=cmd,
        returncode=rc,
        stdout_tail=tail(out),
        stderr_tail=tail(err),
        started_at=started.isoformat(),
        duration_s=dur,
    )


# --- Phase 1: Recon ----------------------------------------------------------

def fingerprint_binary(target: Path) -> tuple[PhaseResult, dict]:
    """Run binary-identifier and parse text output into structured fingerprint."""
    script = REPO_ROOT / "binary-identifier" / "scripts" / "identify_app.py"
    phase = make_phase("recon", "binary-identifier", [PYTHON, str(script), str(target)])
    fp = {"languages": [], "packers": [], "encryption": [], "raw": phase.stdout_tail}
    section = None
    for line in phase.stdout_tail.splitlines():
        s = line.strip()
        if s.startswith("[Language/Compiler]"):
            section = "languages"
        elif s.startswith("[Packer/Protection]"):
            section = "packers"
        elif s.startswith("[Encryption/Hint]") or s.startswith("[Misc/Indicators]"):
            section = "encryption"
        elif s.startswith("[+]") and section:
            fp[section].append(s.removeprefix("[+]").strip())
    return phase, fp


# --- Strategy selection ------------------------------------------------------

def choose_breach_skill(target: Path, fp: dict) -> Optional[str]:
    """Return the sub-skill name to run in Phase 2, or None if nothing fits."""
    name = target.name.lower()
    if target.is_dir():
        if any(p.name.lower() == "app.asar" for p in _iter_repo_files(target) if p.suffix.lower() == ".asar"):
            return "electron-builder-unpacker"
    if name.endswith(".asar"):
        return "electron-builder-unpacker"
    if name.endswith(".js.map") or "://" in str(target):
        return "javascript-deobfuscator"
    if "Python (Nuitka)" in fp.get("languages", []) or "Nuitka (Onefile)" in fp.get("packers", []):
        parent = target.parent
        has_encrypted = any(parent.rglob("*.encrypted")) if parent.exists() else False
        return "nuitka-decryptor" if has_encrypted else "ida-nuitka-reconstructor"
    if "C# / .NET" in fp.get("languages", []):
        return "dotnet-decompiler"
    if "PyInstaller" in " ".join(fp.get("packers", [])):
        return "pyinstaller-unpacker"
    if "Tauri" in " ".join(fp.get("packers", [])):
        return "tauri-unpacker"
    if "Rust" in " ".join(fp.get("languages", [])):
        return "rust-binary-analyzer"
    if "Java" in " ".join(fp.get("languages", [])):
        return "java-decompiler"
    if name.endswith((".apk", ".xapk", ".apks")):
        return "android-apk-pentester"
    if "Android APK" in " ".join(fp.get("packers", [])):
        return "android-apk-pentester"
    return None


def has_source_code_files(target: Path) -> bool:
    """Return True when target is a directory containing readable source/config files."""
    if not target.is_dir():
        return False
    return any(
        p.suffix.lower() in SOURCE_EXTS or p.name.startswith(".env")
        for p in _iter_repo_files(target)
    )


def has_web_deploy_artifacts(target: Path) -> bool:
    """Return True when target contains web/frontend build configs or .env files."""
    return any(
        p.name in WEB_DEPLOY_NAMES or p.name.startswith(".env")
        for p in _iter_repo_files(target)
    )


def find_openapi_specs(target: Path) -> list[Path]:
    """Return OpenAPI/Swagger JSON files inside target."""
    if target.is_file():
        return [target] if target.name.lower() in OPENAPI_NAMES else []
    return [p for p in _iter_repo_files(target) if p.name.lower() in OPENAPI_NAMES][:5]


def has_container_cloud_artifacts(target: Path) -> bool:
    """Return True when target contains Docker, Kubernetes, or Terraform files."""
    if target.is_file():
        return target.name in {"Dockerfile", "docker-compose.yml", "docker-compose.yaml"} or target.suffix in {".tf", ".yaml", ".yml"}
    names = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
    return any(p.name in names or p.suffix == ".tf" for p in _iter_repo_files(target))


def has_supply_chain_artifacts(target: Path) -> bool:
    """Return True when target contains dependency manifests or lockfiles."""
    names = {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "requirements.txt",
        "pyproject.toml",
        "pom.xml",
        "build.gradle",
        "Cargo.toml",
        "Cargo.lock",
        "packages.config",
    }
    return any(p.name in names or p.suffix == ".csproj" for p in _iter_repo_files(target))


# --- Phase runners -----------------------------------------------------------

def run_electron_unpack(target: Path, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "electron-builder-unpacker" / "scripts" / "unpack_electron_builder.py"
    cmd = [PYTHON, str(script), str(target), "--out", str(out_dir / "electron-unpacked")]
    return make_phase("breach", "electron-builder-unpacker", cmd)


def run_electron_analyze(source_dir: Path, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "electron-app-analyzer" / "scripts" / "analyze_electron.py"
    cmd = [PYTHON, str(script), str(source_dir), "--out", str(out_dir / "electron-analysis")]
    return make_phase("audit", "electron-app-analyzer", cmd)


def run_js_extract(url_or_path: str, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "javascript-deobfuscator" / "scripts" / "extract_sourcemap.py"
    cmd = [PYTHON, str(script), url_or_path, str(out_dir / "recovered_code")]
    return make_phase("breach", "javascript-deobfuscator", cmd)


def run_ida_nuitka_reconstruct(target: Path, out_dir: Path) -> PhaseResult:
    nuitka_out = out_dir / "nuitka-reconstructed"
    nuitka_out.mkdir(parents=True, exist_ok=True)
    strings_json = str(nuitka_out / "extracted_strings.json")

    extract_script = REPO_ROOT / "ida-nuitka-reconstructor" / "scripts" / "extract_rsrc_strings.py"
    phase1 = make_phase("breach:extract", "ida-nuitka-reconstructor",
                        [PYTHON, str(extract_script), "--binary", str(target), "--out", strings_json,
                         "--dump-raw", str(nuitka_out / "raw_strings.txt")])

    if phase1.returncode != 0:
        phase1.notes.append("String extraction failed - check PE format")
        return phase1

    recon_script = REPO_ROOT / "ida-nuitka-reconstructor" / "scripts" / "reconstruct_nuitka_source.py"
    phase2 = make_phase("breach:reconstruct", "ida-nuitka-reconstructor",
                        [PYTHON, str(recon_script), "--strings", strings_json,
                         "--out", str(nuitka_out / "source")])

    return PhaseResult(
        name="breach",
        skill="ida-nuitka-reconstructor",
        command=phase1.command + ["&&"] + phase2.command,
        returncode=phase2.returncode,
        stdout_tail=phase1.stdout_tail + "\n---\n" + phase2.stdout_tail,
        stderr_tail=phase1.stderr_tail + "\n" + phase2.stderr_tail,
        started_at=phase1.started_at,
        duration_s=phase1.duration_s + phase2.duration_s,
        artifacts=[strings_json, str(nuitka_out / "source")],
        notes=phase1.notes + phase2.notes,
    )


def run_dotnet_decompile(target: Path, out_dir: Path) -> PhaseResult:
    dotnet_out = out_dir / "dotnet-decompiled"
    dotnet_out.mkdir(parents=True, exist_ok=True)

    decompile_script = REPO_ROOT / "dotnet-decompiler" / "scripts" / "decompile_dotnet.py"
    phase1 = make_phase("breach:decompile", "dotnet-decompiler",
                        [PYTHON, str(decompile_script), str(target), "--out", str(dotnet_out)])

    if phase1.returncode != 0:
        phase1.notes.append("Decompilation failed - check .NET runtime / ilspycmd")
        return phase1

    analyze_script = REPO_ROOT / "dotnet-decompiler" / "scripts" / "analyze_dotnet.py"
    phase2 = make_phase("audit:dotnet", "dotnet-decompiler",
                        [PYTHON, str(analyze_script), str(dotnet_out), "--out", str(dotnet_out / "analysis")])

    return PhaseResult(
        name="breach", skill="dotnet-decompiler",
        command=phase1.command + ["&&"] + phase2.command,
        returncode=phase2.returncode,
        stdout_tail=phase1.stdout_tail + "\n---\n" + phase2.stdout_tail,
        stderr_tail=phase1.stderr_tail + "\n" + phase2.stderr_tail,
        started_at=phase1.started_at,
        duration_s=phase1.duration_s + phase2.duration_s,
        artifacts=[str(dotnet_out)],
        notes=phase1.notes + phase2.notes,
    )


def run_pyinstaller_unpack(target: Path, out_dir: Path) -> PhaseResult:
    pyinst_out = out_dir / "pyinstaller-unpacked"
    pyinst_out.mkdir(parents=True, exist_ok=True)

    unpack_script = REPO_ROOT / "pyinstaller-unpacker" / "scripts" / "unpack_pyinstaller.py"
    phase1 = make_phase("breach:unpack", "pyinstaller-unpacker",
                        [PYTHON, str(unpack_script), str(target), "--out", str(pyinst_out)])

    if phase1.returncode != 0:
        phase1.notes.append("Unpack failed - check PyInstaller format")
        return phase1

    decompile_script = REPO_ROOT / "pyinstaller-unpacker" / "scripts" / "decompile_pyc.py"
    phase2 = make_phase("breach:decompile", "pyinstaller-unpacker",
                        [PYTHON, str(decompile_script), str(pyinst_out), "--out", str(pyinst_out / "decompiled")])

    return PhaseResult(
        name="breach", skill="pyinstaller-unpacker",
        command=phase1.command + ["&&"] + phase2.command,
        returncode=phase2.returncode,
        stdout_tail=phase1.stdout_tail + "\n---\n" + phase2.stdout_tail,
        stderr_tail=phase1.stderr_tail + "\n" + phase2.stderr_tail,
        started_at=phase1.started_at,
        duration_s=phase1.duration_s + phase2.duration_s,
        artifacts=[str(pyinst_out)],
        notes=phase1.notes + phase2.notes,
    )


def run_rust_analyze(target: Path, out_dir: Path) -> PhaseResult:
    rust_out = out_dir / "rust-analysis"
    rust_out.mkdir(parents=True, exist_ok=True)
    script = REPO_ROOT / "rust-binary-analyzer" / "scripts" / "analyze_rust.py"
    phase = make_phase("breach:rust-analyze", "rust-binary-analyzer",
                       [PYTHON, str(script), str(target), "--out", str(rust_out)])
    phase.artifacts = [str(rust_out)]

    info_json = rust_out / "rust_info.json"
    if info_json.exists():
        try:
            info = json.loads(info_json.read_text(encoding="utf-8"))
            if info.get("is_tauri"):
                phase.notes.append("Tauri detected - will auto-chain tauri-unpacker")
        except Exception:
            pass
    return phase


def run_tauri_unpack(target: Path, out_dir: Path) -> PhaseResult:
    tauri_out = out_dir / "tauri-unpacked"
    tauri_out.mkdir(parents=True, exist_ok=True)

    unpack_script = REPO_ROOT / "tauri-unpacker" / "scripts" / "unpack_tauri.py"
    phase1 = make_phase("breach:tauri-unpack", "tauri-unpacker",
                        [PYTHON, str(unpack_script), str(target), "--out", str(tauri_out)])

    assets_dir = tauri_out / "assets"
    if assets_dir.exists() and any(assets_dir.rglob("*")):
        analyze_script = REPO_ROOT / "tauri-unpacker" / "scripts" / "analyze_tauri.py"
        analysis_out = out_dir / "tauri-analysis"
        phase2 = make_phase("audit:tauri-analyze", "tauri-unpacker",
                            [PYTHON, str(analyze_script), str(tauri_out), "--out", str(analysis_out)])

        return PhaseResult(
            name="breach:tauri", skill="tauri-unpacker",
            command=phase1.command + ["&&"] + phase2.command,
            returncode=phase2.returncode,
            stdout_tail=phase1.stdout_tail + "\n---\n" + phase2.stdout_tail,
            stderr_tail=phase1.stderr_tail + "\n" + phase2.stderr_tail,
            started_at=phase1.started_at,
            duration_s=phase1.duration_s + phase2.duration_s,
            artifacts=[str(tauri_out), str(analysis_out)],
            notes=phase1.notes + phase2.notes,
        )
    return phase1


def run_java_decompile(target: Path, out_dir: Path) -> PhaseResult:
    java_out = out_dir / "java-decompiled"
    java_out.mkdir(parents=True, exist_ok=True)

    decompile_script = REPO_ROOT / "java-decompiler" / "scripts" / "decompile_java.py"
    phase1 = make_phase("breach:java-decompile", "java-decompiler",
                        [PYTHON, str(decompile_script), str(target), "--out", str(java_out)])

    src_dir = java_out / "src"
    if src_dir.exists() and any(src_dir.rglob("*.java")):
        analyze_script = REPO_ROOT / "java-decompiler" / "scripts" / "analyze_java.py"
        analysis_out = out_dir / "java-analysis"
        phase2 = make_phase("audit:java-analyze", "java-decompiler",
                            [PYTHON, str(analyze_script), str(src_dir), "--out", str(analysis_out)])

        return PhaseResult(
            name="breach:java", skill="java-decompiler",
            command=phase1.command + ["&&"] + phase2.command,
            returncode=phase2.returncode,
            stdout_tail=phase1.stdout_tail + "\n---\n" + phase2.stdout_tail,
            stderr_tail=phase1.stderr_tail + "\n" + phase2.stderr_tail,
            started_at=phase1.started_at,
            duration_s=phase1.duration_s + phase2.duration_s,
            artifacts=[str(java_out), str(analysis_out)],
            notes=phase1.notes + phase2.notes,
        )
    return phase1


def run_android_analyze(target: Path, out_dir: Path) -> PhaseResult:
    android_out = out_dir / "android-apk-analysis"
    android_out.mkdir(parents=True, exist_ok=True)
    script = REPO_ROOT / "android-apk-pentester" / "scripts" / "analyze_apk.py"
    phase = make_phase(
        "breach:android-static",
        "android-apk-pentester",
        [PYTHON, str(script), str(target), "--out", str(android_out)],
    )
    phase.artifacts = [str(android_out)]
    return phase


def run_network_analyze(target: Path, out_dir: Path, har_file: str | None = None) -> PhaseResult:
    net_out = out_dir / "network-analysis"
    net_out.mkdir(parents=True, exist_ok=True)
    traffic_file = har_file or str(target)
    analyze_script = REPO_ROOT / "network-interceptor" / "scripts" / "analyze_traffic.py"
    return make_phase("audit:network", "network-interceptor",
                      [PYTHON, str(analyze_script), traffic_file, "--out", str(net_out)])


def run_memory_scan(dump_file: str, out_dir: Path) -> PhaseResult:
    mem_out = out_dir / "memory-analysis"
    mem_out.mkdir(parents=True, exist_ok=True)
    scan_script = REPO_ROOT / "memory-dumper" / "scripts" / "scan_memory.py"
    return make_phase("audit:memory", "memory-dumper",
                      [PYTHON, str(scan_script), dump_file, "--out", str(mem_out)])


def run_find_patch_targets(source_dir: Path, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "dotnet-patcher" / "scripts" / "find_patch_targets.py"
    targets_json = out_dir / "patch_targets.json"
    return make_phase("audit:patch-targets", "dotnet-patcher",
                      [PYTHON, str(script), str(source_dir), "--out", str(targets_json), "--verbose"])


def run_audit_generic(source_dir: Path, out_dir: Path) -> PhaseResult:
    """Run polyglot redacted secret/license/protection scan on source_dir."""
    script = REPO_ROOT / "dotnet-decompiler" / "scripts" / "analyze_dotnet.py"
    audit_out = out_dir / "audit-results"
    return make_phase("audit:secrets", "dotnet-decompiler",
                      [PYTHON, str(script), str(source_dir), "--out", str(audit_out)])


def run_license_audit(source_dir: Path, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "license-robustness-audit" / "scripts" / "audit_license.py"
    audit_out = out_dir / "license-audit"
    phase = make_phase("audit:license", "license-robustness-audit",
                       [PYTHON, str(script), str(source_dir), "--out", str(audit_out)])
    phase.artifacts = [str(audit_out)]
    return phase


def run_web_deploy_audit(target: Path, out_dir: Path) -> PhaseResult:
    """Run web-app-scanner pre-deploy source/config/sourcemap/XSS audit."""
    audit_out = out_dir / "deploy-audit"
    script = REPO_ROOT / "web-app-scanner" / "scripts" / "deploy_audit.py"
    phase = make_phase(
        "audit:web-deploy",
        "web-app-scanner",
        [PYTHON, str(script), str(target), "--out", str(audit_out)],
    )
    phase.artifacts = [str(audit_out)]
    return phase


def run_openapi_audit(spec_path: Path, out_dir: Path, idx: int = 1) -> PhaseResult:
    """Run static OpenAPI/Swagger security audit via api-security-tester."""
    sub = "api-spec-audit" if idx == 1 else f"api-spec-audit-{idx}"
    audit_out = out_dir / sub
    script = REPO_ROOT / "api-security-tester" / "scripts" / "test_api_security.py"
    phase = make_phase(
        "audit:openapi",
        "api-security-tester",
        [PYTHON, str(script), "--openapi", str(spec_path), "--out", str(audit_out)],
    )
    phase.artifacts = [str(audit_out)]
    return phase


def run_container_cloud_audit(target: Path, out_dir: Path) -> PhaseResult:
    audit_out = out_dir / "container-cloud-auditor"
    script = REPO_ROOT / "container-cloud-auditor" / "scripts" / "analyze_container_cloud.py"
    phase = make_phase(
        "audit:container-cloud",
        "container-cloud-auditor",
        [PYTHON, str(script), str(target), "--out", str(audit_out)],
    )
    phase.artifacts = [str(audit_out)]
    return phase


def run_supply_chain_audit(target: Path, out_dir: Path) -> PhaseResult:
    audit_out = out_dir / "sbom-supply-chain-auditor"
    script = REPO_ROOT / "sbom-supply-chain-auditor" / "scripts" / "analyze_supply_chain.py"
    phase = make_phase(
        "audit:supply-chain",
        "sbom-supply-chain-auditor",
        [PYTHON, str(script), str(target), "--out", str(audit_out)],
    )
    phase.artifacts = [str(audit_out)]
    return phase


def find_recovered_source(out_dir: Path) -> Path | None:
    candidates = [
        out_dir / "dotnet-decompiled",
        out_dir / "java-decompiled" / "src",
        out_dir / "java-decompiled",
        out_dir / "electron-unpacked",
        out_dir / "tauri-unpacked" / "assets",
        out_dir / "tauri-unpacked",
        out_dir / "nuitka-reconstructed" / "source",
        out_dir / "nuitka-reconstructed",
        out_dir / "pyinstaller-unpacked" / "decompiled",
        out_dir / "pyinstaller-unpacked",
        out_dir / "recovered_code",
    ]
    for c in candidates:
        if c.exists() and any(c.rglob("*")):
            return c
    return None


def run_nuitka_extract(target: Path, out_dir: Path) -> PhaseResult:
    script = REPO_ROOT / "nuitka-decryptor" / "scripts" / "analyze_binary.py"
    cmd = [PYTHON, str(script), str(target)]
    phase = make_phase("breach", "nuitka-decryptor", cmd)
    (out_dir / "nuitka").mkdir(parents=True, exist_ok=True)
    (out_dir / "nuitka" / "analyze.txt").write_text(
        phase.stdout_tail + "\n\n--- STDERR ---\n" + phase.stderr_tail,
        encoding="utf-8",
    )
    return phase


# --- Phase 3e: dynamic evidence (auto) + guided next steps -------------------

def _find_files(roots: list[Path], suffixes: tuple[str, ...], name_globs: tuple[str, ...] = ()) -> list[Path]:
    hits: list[Path] = []
    for root in roots:
        if not root or not root.exists():
            continue
        for p in _iter_repo_files(root):
            if p.suffix.lower() in suffixes or any(p.match(g) for g in name_globs):
                hits.append(p)
    return hits


def auto_dynamic_evidence(target_path: Path | None, out_dir: Path, report: MissionReport) -> None:
    roots = [p for p in (target_path, out_dir) if p]

    caps = _find_files(roots, (".har",), ("captured*.json", "*flow*.json"))
    if caps:
        report.phases.append(run_network_analyze(caps[0], out_dir, har_file=str(caps[0])))

    dumps = _find_files(roots, (".dmp", ".dump", ".raw", ".mem"))
    if dumps:
        report.phases.append(run_memory_scan(str(dumps[0]), out_dir))


def write_guidance(target_arg: str, fp: dict, out_dir: Path, ran_capture: bool, ran_dump: bool) -> Path:
    langs = " ".join(fp.get("languages", [])) if isinstance(fp, dict) else ""
    packers = " ".join(fp.get("packers", [])) if isinstance(fp, dict) else ""
    is_native = bool((isinstance(fp, dict) and (fp.get("languages") or fp.get("packers"))))

    L = ["# Guided Next Steps (defensive)", "",
         "Steps the orchestrator cannot fully automate because they need a running",
         "process, live traffic, or authorized active probing. Run them yourself on the",
         "authorized target; each stays within MASTER_POLICY.md.", ""]

    L.append("## Dynamic & Live Verification")
    if not ran_capture:
        L += ["- **Capture app traffic** (network-interceptor) — needs the app running through a proxy:",
              "  ```bash",
              "  python network-interceptor/scripts/capture_traffic.py --port 8080 --duration 120 --out captured.har",
              "  ```",
              "  Then re-run the orchestrator; it auto-analyses the HAR."]
    else:
        L.append("- Network capture found and analysed automatically. ✔")
    if not ran_dump:
        L += ["- **Dump a process & scan for secrets** (memory-dumper) — needs the target process running:",
              "  ```bash",
              "  python memory-dumper/scripts/dump_process.py --name <proc>.exe --out proc.dmp",
              "  python memory-dumper/scripts/scan_memory.py proc.dmp --out output/memory-analysis",
              "  ```"]
    else:
        L.append("- Memory dump found and scanned automatically. ✔")

    L += [
        "- **Authorized live web/API/logic testing** (if this artifact talks to an owned backend):",
        "  ```bash",
        "  python scripts/full_assess.py https://your-authorized-target --authorized --active --api --out output/live",
        "  python web-logic-auditor/scripts/authz_diff.py --url https://your-authorized-target/api/resource/1 --auth-a \"Authorization: Bearer A\" --auth-b \"Authorization: Bearer B\" --authorized",
        "  ```",
    ]

    if is_native:
        L += ["", "## Native-binary analysis (as applicable)",
              f"_Fingerprint: languages=[{langs}] packers=[{packers}]_",
              "- **Anti-debug detection** (anti-debugging-techniques) — review the SKILL.md checklist against the binary.",
              "- **Mitigation audit** (binary-protection-bypass) — identify ASLR/NX/CET/canary posture for the hardening report.",
              "- **Dynamic tracing** (frida-hooker) — needs the process running; generate a *tracing* hook (not a bypass):",
              "  ```bash",
              "  python frida-hooker/scripts/generate_hooks.py --list",
              "  python frida-hooker/scripts/run_frida.py --help",
              "  ```",
              "- **Constraint solving** (symbolic-execution-tools) — needs angr/z3; use for input-reachability analysis.",
              "- **Custom VM / bytecode** (vm-and-bytecode-reverse) — if the binary is an interpreter shell."]

    L += ["", "## Not automated — defensive boundary",
          "Per MASTER_POLICY §2, the toolkit does not auto-produce circumvention. The",
          "following are excluded from the automatic flow: **dotnet-keygen, binary-patcher,",
          "dotnet-patcher, electron-builder-repacker**. For an authorized target, prefer the",
          "defensive alternative: map the validation/entitlement flow, document weaknesses,",
          "and write source-level hardening + tests for the legitimate path."]

    path = out_dir / "GUIDANCE.md"
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
    return path


# --- Mission driver ----------------------------------------------------------

def execute_mission(
    target_arg: str,
    out_dir: Path,
    include_remediation_note: bool = False,
    include_report_package_note: bool = False,
) -> MissionReport:
    started = datetime.now(timezone.utc)
    report = MissionReport(target=target_arg, started_at=started.isoformat(), out_dir=str(out_dir))
    out_dir.mkdir(parents=True, exist_ok=True)

    is_url = "://" in target_arg
    target_path = Path(target_arg) if not is_url else None

    # Phase 1 - Provenance SHA-256 & Recon
    if target_path and target_path.exists() and target_path.is_file():
        report.target_sha256 = compute_sha256(target_path)
        recon, fp = fingerprint_binary(target_path)
        report.phases.append(recon)
        report.fingerprint = fp
    else:
        report.fingerprint = {"note": "skipped (URL or directory target)"}

    # Phase 1.5 - Mitigate (advisory for native targets)
    fp_dict = report.fingerprint if isinstance(report.fingerprint, dict) else {}
    is_native = bool(fp_dict.get("languages") or fp_dict.get("packers"))
    if is_native:
        report.phases.append(PhaseResult(
            name="mitigate",
            skill="(advisory)",
            command=[],
            returncode=0,
            stdout_tail=(
                "Native target - review before patching:\n"
                "  - inventory compiler, packer, and platform hardening flags\n"
                "  - document entitlement, update, storage, and integrity boundaries\n"
                "  - prefer source-level remediation for systems you control\n"
            ),
            stderr_tail="",
            started_at=datetime.now(timezone.utc).isoformat(),
            duration_s=0.0,
        ))

    # Phase 2 - Recover / Breach (auto-select)
    if is_url or (target_arg.endswith(".js.map")):
        report.phases.append(run_js_extract(target_arg, out_dir))
    elif target_path:
        skill = choose_breach_skill(target_path, fp_dict)
        if skill == "electron-builder-unpacker":
            report.phases.append(run_electron_unpack(target_path, out_dir))
        elif skill == "nuitka-decryptor":
            report.phases.append(run_nuitka_extract(target_path, out_dir))
        elif skill == "ida-nuitka-reconstructor":
            report.phases.append(run_ida_nuitka_reconstruct(target_path, out_dir))
        elif skill == "dotnet-decompiler":
            report.phases.append(run_dotnet_decompile(target_path, out_dir))
        elif skill == "pyinstaller-unpacker":
            report.phases.append(run_pyinstaller_unpack(target_path, out_dir))
        elif skill == "tauri-unpacker":
            report.phases.append(run_rust_analyze(target_path, out_dir))
            report.phases.append(run_tauri_unpack(target_path, out_dir))
        elif skill == "rust-binary-analyzer":
            report.phases.append(run_rust_analyze(target_path, out_dir))
        elif skill == "java-decompiler":
            report.phases.append(run_java_decompile(target_path, out_dir))
        elif skill == "android-apk-pentester":
            report.phases.append(run_android_analyze(target_path, out_dir))
        elif skill == "javascript-deobfuscator":
            report.phases.append(run_js_extract(str(target_path), out_dir))
        elif target_path.is_dir() and has_source_code_files(target_path):
            report.phases.append(PhaseResult(
                name="recover",
                skill="(source-tree)",
                command=[],
                returncode=0,
                stdout_tail="Target is already a readable source tree — proceeding directly to Phase 3 security auditors.",
                stderr_tail="",
                started_at=datetime.now(timezone.utc).isoformat(),
                duration_s=0.0,
            ))
        else:
            report.phases.append(PhaseResult(
                name="breach",
                skill="(none)",
                command=[],
                returncode=0,
                stdout_tail="No matching breach skill - manual triage required.",
                stderr_tail="",
                started_at=datetime.now(timezone.utc).isoformat(),
                duration_s=0.0,
                notes=["See TOOLS.md for tool-assisted strategies (dnSpy, x64dbg, Ghidra)."],
            ))

    # Phase 3 - Audit (auto for recovered AND plain source repositories)
    source_dir = find_recovered_source(out_dir)
    if source_dir is None and target_path and target_path.exists() and has_source_code_files(target_path):
        source_dir = target_path

    electron_unpacked = out_dir / "electron-unpacked"
    if electron_unpacked.exists():
        report.phases.append(run_electron_analyze(electron_unpacked, out_dir))

    dotnet_decompiled = out_dir / "dotnet-decompiled"
    if dotnet_decompiled.exists():
        report.phases.append(run_find_patch_targets(dotnet_decompiled, out_dir))

    if source_dir and source_dir != dotnet_decompiled:
        report.phases.append(run_audit_generic(source_dir, out_dir))

    if source_dir:
        report.phases.append(run_license_audit(source_dir, out_dir))

    audit_targets = []
    if target_path and target_path.exists():
        audit_targets.append(target_path)
    if source_dir:
        audit_targets.append(source_dir)

    seen_audit_targets = set()
    openapi_idx = 0
    for audit_target in audit_targets:
        key = str(audit_target.resolve())
        if key in seen_audit_targets:
            continue
        seen_audit_targets.add(key)
        if not audit_target.exists():
            continue
        if has_web_deploy_artifacts(audit_target):
            report.phases.append(run_web_deploy_audit(audit_target, out_dir))
        for spec_file in find_openapi_specs(audit_target):
            openapi_idx += 1
            report.phases.append(run_openapi_audit(spec_file, out_dir, idx=openapi_idx))
        if has_container_cloud_artifacts(audit_target):
            report.phases.append(run_container_cloud_audit(audit_target, out_dir))
        if has_supply_chain_artifacts(audit_target):
            report.phases.append(run_supply_chain_audit(audit_target, out_dir))

    #   3e. Dynamic evidence (auto) + guided next steps.
    phases_before = len(report.phases)
    auto_dynamic_evidence(target_path, out_dir, report)
    dynamic_skills = {p.skill for p in report.phases[phases_before:]}
    ran_capture = "network-interceptor" in dynamic_skills
    ran_dump = "memory-dumper" in dynamic_skills
    guidance_path = write_guidance(target_arg, report.fingerprint, out_dir, ran_capture, ran_dump)
    report.phases.append(PhaseResult(
        name="guided", skill="(guidance)", command=[], returncode=0,
        stdout_tail=f"Auto-ran: capture={ran_capture}, memory-scan={ran_dump}. "
                    f"Manual steps written to {guidance_path.name}.",
        stderr_tail="", started_at=datetime.now(timezone.utc).isoformat(), duration_s=0.0,
        artifacts=[str(guidance_path)],
    ))

    if include_remediation_note:
        report.phases.append(PhaseResult(
            name="remediation",
            skill="(advisory)",
            command=[],
            returncode=0,
            stdout_tail=(
                "Runtime modification is not part of this defensive workflow.\n"
                "Review the recovered source and findings, then implement source-level fixes "
                "for systems you control."
            ),
            stderr_tail="",
            started_at=datetime.now(timezone.utc).isoformat(),
            duration_s=0.0,
        ))

    if include_report_package_note:
        report.phases.append(PhaseResult(
            name="report-package",
            skill="(advisory)",
            command=[],
            returncode=0,
            stdout_tail="Use REPORT.md, findings.json, and mission.json as the export package for defensive review.",
            stderr_tail="",
            started_at=datetime.now(timezone.utc).isoformat(),
            duration_s=0.0,
        ))

    # Phase 4.5 - Aggregate scanner output & validate against report-schema.json.
    try:
        findings_path, findings_summary = findings_aggregator.write_findings(out_dir)
        records = json.loads(findings_path.read_text(encoding="utf-8"))
        val_errors = validate_findings.validate(records)
        findings_summary["schema_valid"] = len(val_errors) == 0
        if val_errors:
            findings_summary["validation_errors"] = val_errors
        report.findings_summary = findings_summary
        report.phases.append(PhaseResult(
            name="findings", skill="(aggregate)",
            command=[],
            returncode=0 if not val_errors else 1,
            stdout_tail=(
                f"Aggregated {findings_summary.get('total', 0)} candidate(s) into "
                f"{findings_path.name} (schema_valid={findings_summary['schema_valid']}). "
                f"By advisory severity: {findings_summary.get('candidate_severity', {})}."
            ),
            stderr_tail="\n".join(val_errors),
            started_at=datetime.now(timezone.utc).isoformat(),
            duration_s=0.0,
            artifacts=[str(findings_path)],
        ))
    except Exception as exc:
        report.findings_summary = {"error": str(exc), "schema_valid": False}

    # Inventory deliverables
    deliverables: dict = {"source": [], "findings": [], "remediation": [], "reports": []}
    for path in out_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = str(path.relative_to(out_dir)).replace("\\", "/")
        lower = path.name.lower()
        if lower.endswith((".js", ".ts", ".jsx", ".tsx", ".py", ".cs", ".java")) or "source" in rel:
            deliverables["source"].append(rel)
        if "secret" in lower or "endpoint" in lower or "finding" in lower:
            deliverables["findings"].append(rel)
        if "remediation" in lower or "fix" in lower:
            deliverables["remediation"].append(rel)
        if lower in {"report.md", "mission.json", "guidance.md"}:
            deliverables["reports"].append(rel)
    report.deliverables = deliverables

    report.finished_at = datetime.now(timezone.utc).isoformat()
    return report


def write_report(report: MissionReport, out_dir: Path) -> None:
    (out_dir / "mission.json").write_text(
        json.dumps(asdict(report), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    lines = [
        "# Authorized Artifact & Repository Audit Report",
        "",
        f"- Target: `{report.target}`",
    ]
    if report.target_sha256:
        lines.append(f"- Target SHA-256: `{report.target_sha256}`")
    lines.extend([
        f"- Started: {report.started_at}",
        f"- Finished: {report.finished_at}",
        f"- Output dir: `{report.out_dir}`",
        "",
        "## Fingerprint",
        "```json",
        json.dumps(report.fingerprint, indent=2, ensure_ascii=False),
        "```",
        "",
        "## Phases",
    ])
    for p in report.phases:
        status = "OK" if p.returncode == 0 else f"FAIL ({p.returncode})"
        lines.extend([
            f"### {p.name} - {p.skill} [{status}] ({p.duration_s:.1f}s)",
            "```",
            "$ " + " ".join(p.command) if p.command else "(no command)",
            "```",
            "<details><summary>stdout (tail)</summary>",
            "",
            "```",
            p.stdout_tail or "(empty)",
            "```",
            "</details>",
            "",
        ])
        if p.stderr_tail:
            lines.extend(["<details><summary>stderr (tail)</summary>", "", "```", p.stderr_tail, "```", "</details>", ""])

    fs = report.findings_summary or {}
    lines.extend([
        "## Findings (verdict discipline)",
        "",
        "Auto-harvested scanner hits are recorded as **candidates** (`needs_validation`) "
        "in `findings.json`, not confirmed vulnerabilities. Authoritative severity is assigned "
        "only after demonstrating a crossed trust boundary + observable result (`AUDIT-METHOD.md`).",
        "",
        "```json",
        json.dumps(fs, indent=2, ensure_ascii=False),
        "```",
        "",
        "Validate with: `python scripts/validate_findings.py output/findings.json`",
        "",
        "## Deliverables",
        "```json",
        json.dumps(report.deliverables, indent=2, ensure_ascii=False),
        "```",
    ])
    (out_dir / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# --- CLI ---------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Authorized Artifact Auditor - recover structure, audit risk, and write defensive reports.",
    )
    parser.add_argument("target", help="File path, directory, or sourcemap URL")
    parser.add_argument("--out", default="output", help="Output directory (default: ./output)")
    parser.add_argument("--require-tools", action="store_true", help="Verify core external tooling before starting")
    args = parser.parse_args()

    is_url = "://" in args.target
    if not is_url and not Path(args.target).exists():
        print(f"[!] Target does not exist: {args.target}", file=sys.stderr)
        return 2

    if args.require_tools:
        missing = [t for t in ("python", "node", "npx") if shutil.which(t) is None]
        if missing:
            print(f"[!] Missing tools: {', '.join(missing)}. See TOOLS.md.", file=sys.stderr)
            return 2

    out_dir = Path(args.out).resolve()
    report = execute_mission(args.target, out_dir)
    write_report(report, out_dir)

    failed = [p for p in report.phases if p.returncode != 0]
    print(f"[+] Phases run: {len(report.phases)} | failed: {len(failed)}")
    print(f"[+] Report: {out_dir / 'REPORT.md'}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
