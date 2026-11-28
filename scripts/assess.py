#!/usr/bin/env python3
"""
assess.py — Master dispatcher: classify a target and route to the right skill.

One entry point for authorized assessment. It looks at the target and decides
which toolkit skill fits, then runs it (or just prints the decision with --dry-run).

Routing:
    CVE-YYYY-NNNN...              -> vulnerability-lookup    (KEV/EPSS/NVD/PoC intel)
    EDB-NNNNN                     -> searching-exploit-db    (Exploit-DB lookup)
    vuln-XXXX.md                  -> pentest-script-generator (PoC & verify scripts)
    IPv4 / CIDR / range / host    -> network-scanner         (nmap port/service scan)
    http(s):// URL (web app)      -> web-app-scanner         (passive/active web recon)
    http(s):// ...*.js.map        -> orchestrate.py          (JS sourcemap recovery)
    'winlogs' / 'eventlog'        -> windows-log-hunter      (event-log threat hunt)
    existing file / directory     -> orchestrate.py          (artifact / source audit)

Only assess targets you own or are authorized to test (see MASTER_POLICY.md).
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

_SKILL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = _SKILL_DIR if (_SKILL_DIR / "network-scanner").is_dir() else _SKILL_DIR.parent
PYTHON = sys.executable

CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")
RANGE_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}-\d{1,3}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
EDB_RE = re.compile(r"^EDB-(\d+)$", re.IGNORECASE)
VULN_MD_RE = re.compile(r"(?:^|[\\/])vuln-\d+\.md$", re.IGNORECASE)
LOG_SENTINELS = {"winlogs", "winlog", "eventlog", "eventlogs"}
HOST_SENTINELS = {"localhost"}

TARGET_TYPES = (
    "network",
    "web",
    "estate",
    "api",
    "deploy",
    "winlog",
    "artifact",
    "apk",
    "jsmap",
    "cve",
    "edb",
    "poc",
)


def is_ip_like(t: str) -> bool:
    if CIDR_RE.match(t) or RANGE_RE.match(t):
        return True
    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        return False


def classify(target: str, forced: str | None = None) -> tuple[str, str]:
    """Return (kind, reason)."""
    if forced:
        return forced, "forced by --type"

    t = target.strip()
    if not t:
        return "unknown", "empty target"

    if t.lower() in LOG_SENTINELS:
        return "winlog", "log sentinel -> Windows Event Log threat hunt"

    if t.lower() in HOST_SENTINELS:
        return "network", "local host -> port & service scan"

    if CVE_RE.match(t):
        return "cve", "CVE identifier -> multi-source threat intelligence lookup"

    if EDB_RE.match(t):
        return "edb", "EDB-ID -> Exploit-DB lookup"

    if "://" in t:
        if t.lower().endswith(".js.map") or t.lower().endswith(".map"):
            return "jsmap", "sourcemap URL -> JS source recovery"
        if t.lower().startswith(("http://", "https://")):
            return "web", "http(s) URL -> web app recon"
        return "unknown", "unrecognized URL scheme"

    if is_ip_like(t):
        return "network", "IP / CIDR / range -> port & service scan"

    if VULN_MD_RE.search(t):
        return "poc", "Strix vuln-XXXX.md report -> PoC & verify script generator"

    p = Path(t)
    if p.exists():
        return "artifact", "existing path -> artifact / source repository audit"

    # bare hostname (has a dot, not an existing local path) -> treat as network host
    if re.match(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$", t):
        return "network", "hostname -> port & service scan (use --type estate for whole-domain web scan)"

    return "unknown", "could not classify target"


def run(cmd: list[str]) -> int:
    print(f"[*] exec: {' '.join(cmd)}\n")
    return subprocess.run(cmd).returncode


def build_command(
    kind: str,
    target: str,
    out: str,
    extra: list[str],
    authorized: bool = False,
    active: bool = False,
) -> list[str] | None:
    auth_flags: list[str] = []
    if kind == "network":
        s = REPO_ROOT / "network-scanner" / "scripts" / "nmap_scan.py"
        return [PYTHON, str(s), target, "--out", f"{out}/nmap", *extra]
    if kind == "web":
        s = REPO_ROOT / "web-app-scanner" / "scripts" / "web_recon.py"
        if active:
            auth_flags.append("--active")
        if authorized:
            auth_flags.append("--authorized")
        return [PYTHON, str(s), target, "--out", f"{out}/web", *auth_flags, *extra]
    if kind == "estate":
        s = REPO_ROOT / "web-app-scanner" / "scripts" / "scan_all.py"
        if active:
            auth_flags.append("--active")
        if authorized:
            auth_flags.append("--authorized")
        return [PYTHON, str(s), target, "--out", f"{out}/estate", *auth_flags, *extra]
    if kind == "api":
        s = REPO_ROOT / "api-security-tester" / "scripts" / "test_api_security.py"
        if active:
            auth_flags.append("--active")
        if authorized:
            auth_flags.append("--authorized")
        return [PYTHON, str(s), target, "--out", f"{out}/api", *auth_flags, *extra]
    if kind == "deploy":
        s = REPO_ROOT / "web-app-scanner" / "scripts" / "deploy_audit.py"
        return [PYTHON, str(s), target, "--out", f"{out}/deploy-audit", *extra]
    if kind == "winlog":
        s = REPO_ROOT / "windows-log-hunter" / "scripts" / "hunt_eventlog.py"
        return [PYTHON, str(s), "--out", f"{out}/hunt", *extra]
    if kind == "apk":
        s = REPO_ROOT / "android-apk-pentester" / "scripts" / "analyze_apk.py"
        return [PYTHON, str(s), target, "--out", f"{out}/apk-analysis", *extra]
    if kind == "cve":
        s = REPO_ROOT / "vulnerability-lookup" / "scripts" / "lookup_vuln.py"
        return [PYTHON, str(s), "--cve", target.upper(), "--out", f"{out}/cve", *extra]
    if kind == "edb":
        s = REPO_ROOT / "searching-exploit-db" / "scripts" / "search_exploit_db.py"
        m = EDB_RE.match(target.strip())
        edb_id = m.group(1) if m else target.strip()
        return [PYTHON, str(s), "--edb-id", edb_id, *extra]
    if kind == "poc":
        s = REPO_ROOT / "antigravity-kit" / "pentest-script-generator" / "scripts" / "generate.py"
        return [PYTHON, str(s), target, "--output-dir", f"{out}/poc", *extra]
    if kind in ("artifact", "jsmap"):
        s = Path(__file__).resolve().parent / "orchestrate.py"
        return [PYTHON, str(s), target, "--out", out, *extra]
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Master authorized assessment dispatcher.")
    ap.add_argument("target", help="IP/CIDR, URL, CVE-ID, EDB-ID, vuln-XXXX.md, 'winlogs', or file/dir path.")
    ap.add_argument("--type", choices=list(TARGET_TYPES),
                    help="Force the target kind instead of auto-detecting.")
    ap.add_argument("--out", default="output", help="Base output directory (default: output).")
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm target ownership/authorization (unlocks active non-destructive checks).")
    ap.add_argument("--active", action="store_true",
                    help="Enable active non-destructive probes on web/estate/api targets (requires --authorized).")
    ap.add_argument("--dry-run", action="store_true", help="Show routing decision without running.")
    ap.add_argument("extra", nargs="*", help="Extra args forwarded to the chosen skill (after --).")
    args = ap.parse_args()

    if args.active and not args.authorized:
        print("[!] --active sends probes to the target and requires --authorized.", file=sys.stderr)
        return 2

    kind, reason = classify(args.target, args.type)
    print(f"[=] Target : {args.target}")
    print(f"[=] Route  : {kind}  ({reason})")

    if kind == "unknown":
        print(f"[!] Could not classify. Force it with --type {{{'|'.join(TARGET_TYPES)}}}.",
              file=sys.stderr)
        return 2

    extra = [a for a in args.extra if a != "--"]
    cmd = build_command(
        kind,
        args.target,
        args.out.rstrip("/"),
        extra,
        authorized=args.authorized,
        active=args.active,
    )
    if not cmd:
        print("[!] No command for this kind.", file=sys.stderr)
        return 2

    if args.dry_run:
        print(f"[i] would run: {' '.join(cmd)}")
        return 0

    return run(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
