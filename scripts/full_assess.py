#!/usr/bin/env python3
"""
full_assess.py — Chained multi-skill assessment orchestrator.

Supports both default read-only recon (Tier 1) and full authorized active
non-destructive security testing (Tier 2: `--authorized --active --api --cve-enrich`):

    network target (IP/CIDR/host)
        1) network-scanner  -> nmap service / safe-scripts / vuln scan
        2) parse open ports -> web-app-scanner recon (+ active probes when authorized)
        3) optional --api   -> api-security-tester on discovered web endpoints
        4) optional --cve-enrich -> vulnerability-lookup on discovered CVEs
        5) aggregate & validate findings.json + output/assessment/REPORT.md

    web URL
        1) web-app-scanner recon (+ --active --crawl when --authorized)
        2) optional --api   -> api-security-tester (OpenAPI, GraphQL, headers)
        3) network-scanner on its host
        4) optional --cve-enrich -> vulnerability-lookup on discovered CVEs
        5) aggregate & validate findings.json + consolidated REPORT.md

    artifact / sourcemap / cve / edb / poc
        delegates to orchestrate.py or assess.py

Only assess targets you own or are authorized to test (MASTER_POLICY.md).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assess  # noqa: E402
import findings_aggregator  # noqa: E402
import validate_findings  # noqa: E402

_SKILL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = _SKILL_DIR if (_SKILL_DIR / "network-scanner").is_dir() else _SKILL_DIR.parent
PYTHON = sys.executable

WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888, 8081, 9443, 3000, 5000}
WEB_SERVICES = {"http", "https", "http-alt", "http-proxy", "https-alt", "http-mgmt"}
CVE_TOKEN_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


class Step:
    def __init__(self, name: str, skill: str, cmd: list[str], rc: int, report: Path | None):
        self.name, self.skill, self.cmd, self.rc, self.report = name, skill, cmd, rc, report


def run_step(name: str, skill: str, cmd: list[str], report: Path | None) -> Step:
    print(f"\n{'='*70}\n[STEP] {name}  ({skill})\n{'='*70}")
    print("  $ " + " ".join(cmd))
    try:
        rc = subprocess.run(cmd).returncode
    except Exception as e:
        print(f"  [!] failed: {e}")
        rc = 1
    return Step(name, skill, cmd, rc, report if (report and report.exists()) else None)


def scan_network(target: str, out: Path, profile: str) -> Step:
    s = REPO_ROOT / "network-scanner" / "scripts" / "nmap_scan.py"
    nmap_out = out / "nmap"
    cmd = [PYTHON, str(s), target, "--profile", profile, "--out", str(nmap_out)]
    return run_step("Network scan", "network-scanner", cmd, nmap_out / "FINDINGS.md")


def web_endpoints_from_nmap(out: Path) -> list[str]:
    """Read nmap findings.json and derive http(s):// endpoints from open web ports."""
    fj = out / "nmap" / "findings.json"
    if not fj.exists():
        return []
    try:
        data = json.loads(fj.read_text(encoding="utf-8"))
    except Exception:
        return []
    urls = []
    for host in data.get("hosts", []):
        addr = host.get("address", "")
        for p in host.get("ports", []):
            port = p.get("port")
            svc = (p.get("service") or "").lower()
            if port in WEB_PORTS or svc in WEB_SERVICES:
                scheme = "https" if port in (443, 8443, 9443) or "https" in svc else "http"
                default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
                urls.append(f"{scheme}://{addr}" + ("" if default else f":{port}"))
    return sorted(set(urls))


def cves_from_nmap(out: Path) -> list[str]:
    """Extract sorted unique CVE identifiers from nmap/findings.json."""
    fj = out / "nmap" / "findings.json"
    if not fj.exists():
        return []
    try:
        raw = fj.read_text(encoding="utf-8")
    except Exception:
        return []
    return sorted({m.group(0).upper() for m in CVE_TOKEN_RE.finditer(raw)})


def recon_web(url: str, out: Path, idx: int, active: bool = False, authorized: bool = False, crawl: int = 0) -> Step:
    s = REPO_ROOT / "web-app-scanner" / "scripts" / "web_recon.py"
    web_out = out / f"web-{idx}"
    cmd = [PYTHON, str(s), url, "--out", str(web_out)]
    if active:
        cmd.append("--active")
    if crawl > 0:
        cmd += ["--crawl", str(crawl)]
    if authorized and (active or crawl > 0):
        cmd.append("--authorized")
    mode_lbl = "active" if active else "passive"
    return run_step(f"Web {mode_lbl} assessment: {url}", "web-app-scanner", cmd, web_out / "FINDINGS.md")


def test_api(url: str, out: Path, idx: int, active: bool = False, authorized: bool = False) -> Step:
    s = REPO_ROOT / "api-security-tester" / "scripts" / "test_api_security.py"
    api_out = out / ("api" if idx == 1 else f"api-{idx}")
    cmd = [PYTHON, str(s), url, "--out", str(api_out)]
    if active and authorized:
        cmd += ["--active", "--authorized"]
    return run_step(f"API/OpenAPI/GraphQL test: {url}", "api-security-tester", cmd, api_out / "FINDINGS.md")


def enrich_cve(cve_id: str, out: Path) -> Step:
    s = REPO_ROOT / "vulnerability-lookup" / "scripts" / "lookup_vuln.py"
    cve_dir = out / "cve-intel" / cve_id.lower()
    cve_dir.mkdir(parents=True, exist_ok=True)
    cmd = [PYTHON, str(s), "--cve", cve_id, "--out", str(cve_dir)]
    return run_step(f"CVE Threat Intel: {cve_id}", "vulnerability-lookup", cmd, cve_dir / f"{cve_id}.md")


def delegate_orchestrate(target: str, out: Path) -> Step:
    s = Path(__file__).resolve().parent / "orchestrate.py"
    cmd = [PYTHON, str(s), target, "--out", str(out)]
    return run_step("Artifact / Repository audit", "orchestrate.py", cmd, out / "REPORT.md")


def consolidate(
    target: str,
    kind: str,
    steps: list[Step],
    out: Path,
    authorized: bool,
    active: bool,
    findings_summary: dict,
) -> Path:
    adir = out / "assessment"
    adir.mkdir(parents=True, exist_ok=True)
    tier = "Tier 2 (Authorized Active Non-Destructive)" if (authorized and active) else "Tier 1 (Passive / Static)"
    lines = [
        f"# Assessment Report — {target}",
        "",
        f"- Target kind: **{kind}**",
        f"- Authorization tier: **{tier}**",
        f"- Steps run: {len(steps)}",
        "",
        "## Steps",
        "",
        "| # | Step | Skill | Result | Sub-report |",
        "|---|---|---|---|---|",
    ]
    for i, st in enumerate(steps, 1):
        status = "OK" if st.rc == 0 else f"FAIL ({st.rc})"
        rep = str(st.report.relative_to(out)).replace("\\", "/") if st.report else "—"
        lines.append(f"| {i} | {st.name} | {st.skill} | {status} | {rep} |")
    lines.append("")

    for st in steps:
        if st.report:
            lines.append(f"## {st.name} — findings")
            lines.append("")
            try:
                body = st.report.read_text(encoding="utf-8")
            except Exception as e:
                body = f"_(could not read {st.report}: {e})_"
            lines.append(body)
            lines.append("")

    lines.extend([
        "## Aggregated Findings Contract (`findings.json`)",
        "",
        "```json",
        json.dumps(findings_summary, indent=2, ensure_ascii=False),
        "```",
        "",
        "## Next steps (authorized follow-up)",
        "- For parameterized endpoints with SQLi authorization: `python web-app-scanner/scripts/sqli_test.py \"<url>\" --authorized`",
        "- For multi-principal IDOR/BOLA verification: `python web-logic-auditor/scripts/authz_diff.py --url \"<url>\" --auth-a \"...\" --auth-b \"...\" --authorized`",
        "- Validate candidate promotion with: `python scripts/validate_findings.py output/findings.json`",
    ])
    report = adir / "REPORT.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    return report


def run_cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chained authorized assessment orchestrator.")
    ap.add_argument("target")
    ap.add_argument("--out", default="output", help="Base output dir (default: output).")
    ap.add_argument("--profile", default="service", help="network-scanner profile (default: service).")
    ap.add_argument("--type", choices=list(assess.TARGET_TYPES))
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm target authorization (required for --active / --crawl).")
    ap.add_argument("--active", action="store_true",
                    help="Enable non-destructive active web/API checks (requires --authorized).")
    ap.add_argument("--crawl", type=int, default=0, metavar="DEPTH",
                    help="Crawl same-host links during active web assessment (requires --authorized).")
    ap.add_argument("--api", action="store_true",
                    help="Include API/OpenAPI/GraphQL security checks on web endpoints.")
    ap.add_argument("--cve-enrich", action="store_true",
                    help="Enrich CVEs discovered by network-scanner via vulnerability-lookup.")
    ap.add_argument("--max-cves", type=int, default=5, help="Max CVEs to enrich (default: 5).")
    args = ap.parse_args(argv)

    if (args.active or args.crawl > 0) and not args.authorized:
        print("[!] --active / --crawl send probes to the target and require --authorized.", file=sys.stderr)
        return 2

    kind, reason = assess.classify(args.target, args.type)
    print(f"[=] Target : {args.target}")
    print(f"[=] Kind   : {kind}  ({reason})")

    out = Path(args.out.rstrip("/"))
    out.mkdir(parents=True, exist_ok=True)
    steps: list[Step] = []

    if kind in ("artifact", "jsmap"):
        steps.append(delegate_orchestrate(args.target, out))

    elif kind == "winlog":
        s = REPO_ROOT / "windows-log-hunter" / "scripts" / "hunt_eventlog.py"
        steps.append(run_step("Windows log hunt", "windows-log-hunter",
                              [PYTHON, str(s), "--out", str(out / "hunt")],
                              out / "hunt" / "FINDINGS.md"))

    elif kind == "network":
        eff_profile = "safe-scripts" if (args.active and args.profile == "service") else args.profile
        steps.append(scan_network(args.target, out, eff_profile))
        urls = web_endpoints_from_nmap(out)
        if urls:
            print(f"\n[i] Discovered {len(urls)} web endpoint(s): {', '.join(urls)}")
        else:
            print("\n[i] No web ports discovered (or nmap unavailable) — skipping web recon.")
        for i, url in enumerate(urls, 1):
            steps.append(recon_web(url, out, i, active=args.active, authorized=args.authorized, crawl=args.crawl))
            if args.api:
                steps.append(test_api(url, out, i, active=args.active, authorized=args.authorized))
        if args.cve_enrich:
            for cve_id in cves_from_nmap(out)[:args.max_cves]:
                steps.append(enrich_cve(cve_id, out))

    elif kind in ("web", "api"):
        if kind == "web":
            steps.append(recon_web(args.target, out, 1, active=args.active, authorized=args.authorized, crawl=args.crawl))
        if args.api or kind == "api":
            steps.append(test_api(args.target, out, 1, active=args.active, authorized=args.authorized))
        host = urlparse(args.target).hostname
        if host:
            eff_profile = "safe-scripts" if (args.active and args.profile == "service") else args.profile
            steps.append(scan_network(host, out, eff_profile))
            if args.cve_enrich:
                for cve_id in cves_from_nmap(out)[:args.max_cves]:
                    steps.append(enrich_cve(cve_id, out))

    elif kind in ("cve", "edb", "poc", "estate", "deploy", "apk"):
        cmd = assess.build_command(kind, args.target, str(out), [], authorized=args.authorized, active=args.active)
        if cmd:
            steps.append(run_step(f"Dispatched {kind}", kind, cmd, None))

    else:
        print("[!] Could not classify target. Use --type.", file=sys.stderr)
        return 2

    findings_path, findings_summary = findings_aggregator.write_findings(out)
    records = json.loads(findings_path.read_text(encoding="utf-8"))
    val_errors = validate_findings.validate(records)
    findings_summary["schema_valid"] = len(val_errors) == 0
    if val_errors:
        findings_summary["validation_errors"] = val_errors

    report = consolidate(args.target, kind, steps, out, args.authorized, args.active, findings_summary)
    ok = sum(1 for s in steps if s.rc == 0)
    print(f"\n[+] Done: {ok}/{len(steps)} step(s) OK.")
    print(f"[+] Aggregated findings: {findings_path} (schema_valid={findings_summary['schema_valid']})")
    print(f"[+] Consolidated report: {report}")
    return 0 if not val_errors else 1


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
