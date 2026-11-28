#!/usr/bin/env python3
"""
findings_aggregator.py — Normalize sub-skill scanner output into one findings.json
that follows the verdict discipline in AUDIT-METHOD.md / report-schema.json.

Design principle (from the Cloudflare security-audit method): a static/heuristic
scanner hit has NOT demonstrated a crossed trust boundary with an observable
result. It is a *candidate*, so every auto-harvested finding is emitted as
`needs_validation` — never `confirmed`. The scanner's own severity is preserved
as `candidate_severity` (advisory triage priority only). A human or a verifier
step promotes a candidate to `confirmed` (adding boundary/trace/evidence/fix) or
to `rejected`; this module never assigns authoritative severity itself.

Used by orchestrate.py and full_assess.py, and importable/testable standalone.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

_SEVERITIES = {"critical", "high", "medium", "low", "informational"}
_FP_SANITIZE = re.compile(r"[^A-Za-z0-9._:/@+-]+")

_ELECTRON_SEVERITY = {
    "nodeintegration enabled": "high",
    "contextisolation disabled": "high",
    "enableremotemodule enabled": "high",
    "websecurity disabled": "high",
    "allowrunninginsecurecontent enabled": "medium",
    "sandbox disabled": "medium",
    "ipcrenderer exposed broadly": "medium",
    "unsafe eval usage": "medium",
    "shell.openexternal usage": "medium",
    "remote module import": "medium",
}


def _norm_severity(value: Any) -> str:
    """Map a scanner's severity string onto the canonical enum; default 'low'."""
    s = str(value or "").strip().lower()
    if s in _SEVERITIES:
        return s
    return {
        "crit": "critical",
        "warn": "medium",
        "warning": "medium",
        "moderate": "medium",
        "info": "informational",
        "note": "informational",
    }.get(s, "low")


def _fingerprint(skill: str, category: str, file: str, line: Any, title: str) -> str:
    """Stable, schema-safe id that survives re-runs (path is normalized)."""
    norm_file = str(file or "").replace("\\", "/").lower()
    digest = hashlib.sha1(
        f"{skill}|{category}|{norm_file}|{line}|{title}".encode("utf-8", "replace")
    ).hexdigest()[:12]
    prefix = _FP_SANITIZE.sub("-", f"{skill}:{category}").strip("-") or "finding"
    return f"{prefix}:{digest}"


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _candidate(
    skill: str,
    category: str,
    title: str,
    file: str,
    line: Any,
    severity: Any,
    evidence: Iterable[str],
    missing_fact: str,
    validation_plan: str,
) -> dict:
    line_int: int | None
    try:
        line_int = int(line)
    except (TypeError, ValueError):
        line_int = None
    location: dict[str, Any] = {"file": str(file or "unknown")}
    if line_int is not None and line_int >= 0:
        location["line"] = line_int
    ev = [str(e).strip() for e in evidence if str(e).strip()]
    return {
        "verdict": "needs_validation",
        "fingerprint": _fingerprint(skill, category, file, line, title),
        "skill": skill,
        "title": title or category or "candidate",
        "category": category or "general",
        "candidate_severity": _norm_severity(severity),
        "location": location,
        "evidence": ev,
        "missing_fact": missing_fact,
        "validation_plan": validation_plan,
    }


# --- Per-skill adapters ------------------------------------------------------

_GENERIC_MISSING = (
    "Static/heuristic match only: the crossed boundary, reachability, and "
    "observable result are not yet demonstrated."
)


def _infer_skill_name(default_skill: str, data: Any) -> str:
    if isinstance(data, dict):
        explicit = data.get("skill")
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()
        if "url" in data and isinstance(data.get("findings"), list):
            return "web-app-scanner"
        if "hosts" in data and isinstance(data.get("findings"), list):
            return "network-scanner"
    low = default_skill.lower()
    if low.startswith("web-") or low in {"web", "deploy-audit", "estate"}:
        return "web-app-scanner"
    if low == "nmap":
        return "network-scanner"
    if low == "hunt":
        return "windows-log-hunter"
    if low.startswith("api"):
        return "api-security-tester"
    return default_skill


def _from_generic_findings(skill: str, data: Any, plan: str) -> list[dict]:
    """Read {'findings': [{severity,category,title,file|path|url,line,evidence|detail}]}."""
    out: list[dict] = []
    items = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return out
    resolved_skill = _infer_skill_name(skill, data)
    default_url = str(data.get("url") or data.get("target") or "unknown") if isinstance(data, dict) else "unknown"

    for it in items:
        if not isinstance(it, dict):
            continue
        # Skip pure informational TLS/cert banners if desired? Keep them normalized as informational candidates
        ev = []
        for key in ("evidence", "detail", "recommendation", "why", "fix", "reason"):
            val = it.get(key)
            if val:
                ev.append(f"{key}: {val}")
        loc_file = str(it.get("file") or it.get("path") or it.get("url") or default_url or "unknown")
        out.append(_candidate(
            skill=resolved_skill,
            category=str(it.get("category") or it.get("id") or "general"),
            title=str(it.get("title") or it.get("category") or "candidate"),
            file=loc_file,
            line=it.get("line"),
            severity=it.get("severity"),
            evidence=ev,
            missing_fact=_GENERIC_MISSING,
            validation_plan=plan,
        ))
    return out


def _from_electron_analysis(data: Any) -> list[dict]:
    """Normalize electron-app-analyzer's `electron_analysis.json` (`file_findings`)."""
    out: list[dict] = []
    if not isinstance(data, dict):
        return out
    file_findings = data.get("file_findings")
    if not isinstance(file_findings, dict):
        return out
    plan = (
        "Inspect the BrowserWindow creation and preload/ipcMain handlers to confirm "
        "untrusted renderer content can cross into main-process execution."
    )
    for rel_file, labels in file_findings.items():
        if not isinstance(labels, list):
            continue
        for label in labels:
            lbl = str(label).strip()
            if not lbl:
                continue
            sev = _ELECTRON_SEVERITY.get(lbl.lower(), "low")
            cat = "electron-ipc" if "ipc" in lbl.lower() else "electron-webpreferences"
            out.append(_candidate(
                skill="electron-app-analyzer",
                category=cat,
                title=f"Electron indicator: {lbl}",
                file=str(rel_file),
                line=None,
                severity=sev,
                evidence=[f"pattern matched in {rel_file}: {lbl}"],
                missing_fact="Static Electron indicator; untrusted input reachability to BrowserWindow/IPC sink not yet verified.",
                validation_plan=plan,
            ))
    return out


def _from_apk_analysis(data: Any) -> list[dict]:
    """Normalize android-apk-pentester's `apk_analysis.json` without exposing secrets."""
    out: list[dict] = []
    if not isinstance(data, dict):
        return out
    apk_file = str(data.get("file") or "AndroidManifest.xml")
    plan = (
        "Decompile with java-decompiler/JADX and verify in an isolated Android lab "
        "emulator whether the component, permission, or key is reachable by an untrusted caller."
    )

    for perm in data.get("dangerous_permissions", []) or []:
        if not isinstance(perm, dict):
            continue
        p_name = str(perm.get("permission") or "android.permission.UNKNOWN")
        desc = str(perm.get("description") or "")
        out.append(_candidate(
            skill="android-apk-pentester",
            category="android-permission",
            title=f"Dangerous Android permission requested: {p_name}",
            file=apk_file,
            line=None,
            severity="low",
            evidence=[f"{p_name}: {desc}"],
            missing_fact="Permission declaration alone does not prove abuse or excessive privilege without reviewing runtime usage.",
            validation_plan=plan,
        ))

    interesting = data.get("interesting_strings")
    if isinstance(interesting, dict):
        for key_item in interesting.get("api_keys", []) or []:
            if not isinstance(key_item, dict):
                continue
            k_type = str(key_item.get("type") or "api-key")
            if k_type == "uuid":
                continue
            fp = str(key_item.get("fingerprint") or "redacted")
            length = key_item.get("length", "?")
            out.append(_candidate(
                skill="android-apk-pentester",
                category="secret",
                title=f"Embedded {k_type} indicator in DEX ({fp})",
                file=apk_file,
                line=None,
                severity="high" if "stripe" in k_type or "google-api" in k_type else "medium",
                evidence=[f"type={k_type}, fingerprint={fp}, len={length}"],
                missing_fact="Confirm whether the key is unrestricted/privileged on the backend or an intentionally public client identifier.",
                validation_plan=plan,
            ))

    return out


def harvest(out_dir: Path) -> list[dict]:
    """Scan a completed orchestrator/assessment output dir and return normalized candidate records."""
    findings: list[dict] = []
    seen: set[str] = set()

    def _add(records: Iterable[dict]) -> None:
        for rec in records:
            if rec["fingerprint"] in seen:
                continue
            seen.add(rec["fingerprint"])
            findings.append(rec)

    sources = [
        ("container-cloud-auditor",
         out_dir / "container-cloud-auditor" / "findings.json",
         "Render the config for the real deployment and confirm the risky setting "
         "reaches a live/exposed surface before treating it as confirmed."),
        ("sbom-supply-chain-auditor",
         out_dir / "sbom-supply-chain-auditor" / "findings.json",
         "Verify the flagged package/version is actually resolved and installed in "
         "the build, and check the advisory against the pinned lockfile."),
        ("license-robustness-audit",
         out_dir / "license-audit" / "license_findings.json",
         "Trace the validation path in the running app (owner-observed) to confirm "
         "the weakness is reachable; keep this defensive — no bypass is produced."),
        ("secrets-scan",
         out_dir / "audit-results" / "findings.json",
         "Confirm the value is a live secret (not a placeholder/test fixture) and "
         "that it is reachable by an untrusted principal before confirming."),
        ("secrets-scan",
         out_dir / "dotnet-decompiled" / "analysis" / "findings.json",
         "Confirm the decompiled secret/token is active and reachable by an untrusted principal."),
        ("web-app-scanner",
         out_dir / "deploy-audit" / "findings.json",
         "Verify the pre-deploy secret/sourcemap/XSS sink is effective in the production build and reachable."),
        ("api-security-tester",
         out_dir / "api-spec-audit" / "findings.json",
         "Confirm on a staging/authorized API instance that the flagged route or JWT/schema behavior holds at runtime."),
        ("api-security-tester",
         out_dir / "api" / "findings.json",
         "Confirm with an authorized baseline/non-owner request whether the exposed spec, introspection, or header gap crosses a trust boundary."),
        ("network-scanner",
         out_dir / "nmap" / "findings.json",
         "Verify network reachability from the untrusted segment and confirm exact service patch level before confirming."),
        ("windows-log-hunter",
         out_dir / "hunt" / "findings.json",
         "Correlate the Windows Event ID against authorized admin/maintenance activity on the host."),
    ]

    handled_paths: set[Path] = set()
    for skill, path, plan in sources:
        if not path.exists():
            continue
        handled_paths.add(path.resolve())
        data = _load_json(path)
        if data is not None:
            _add(_from_generic_findings(skill, data, plan))

    # Dedicated adapter: electron-app-analyzer
    elec_json = out_dir / "electron-analysis" / "electron_analysis.json"
    if elec_json.exists():
        handled_paths.add(elec_json.resolve())
        elec_findings_map = out_dir / "electron-analysis" / "findings.json"
        if elec_findings_map.exists():
            handled_paths.add(elec_findings_map.resolve())
        _add(_from_electron_analysis(_load_json(elec_json)))

    # Dedicated adapter: android-apk-pentester
    apk_json = out_dir / "android-apk-analysis" / "apk_analysis.json"
    if apk_json.exists():
        handled_paths.add(apk_json.resolve())
        _add(_from_apk_analysis(_load_json(apk_json)))

    # Fallback: any other *findings*.json produced by web-1..N, api-1..N, or future skills.
    for path in sorted(out_dir.rglob("*findings*.json")):
        if path.name == "findings.json" and path.parent == out_dir:
            continue  # our own aggregated file
        if path.resolve() in handled_paths:
            continue
        rel_parent = path.parent.name or "unknown-skill"
        data = _load_json(path)
        if data is None:
            continue
        _add(_from_generic_findings(
            rel_parent,
            data,
            "Reproduce the candidate safely on the authorized target and record boundary + observed result.",
        ))

    return findings


def summarize(findings: list[dict]) -> dict:
    """Counts by verdict and, for candidates, by advisory severity."""
    by_verdict: dict[str, int] = {}
    by_candidate_severity: dict[str, int] = {}
    by_skill: dict[str, int] = {}
    for f in findings:
        by_verdict[f["verdict"]] = by_verdict.get(f["verdict"], 0) + 1
        by_skill[f["skill"]] = by_skill.get(f["skill"], 0) + 1
        if f["verdict"] == "needs_validation":
            sev = f.get("candidate_severity", "low")
            by_candidate_severity[sev] = by_candidate_severity.get(sev, 0) + 1
    return {
        "total": len(findings),
        "by_verdict": by_verdict,
        "candidate_severity": by_candidate_severity,
        "by_skill": by_skill,
    }


def write_findings(out_dir: Path) -> tuple[Path, dict]:
    """Harvest, write output/findings.json, and return (path, summary)."""
    findings = harvest(out_dir)
    path = out_dir / "findings.json"
    path.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    return path, summarize(findings)


if __name__ == "__main__":
    import sys
    d = Path(sys.argv[1] if len(sys.argv) > 1 else "output").resolve()
    p, s = write_findings(d)
    print(f"[+] Wrote {p}")
    print(json.dumps(s, indent=2))
