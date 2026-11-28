#!/usr/bin/env python3
"""
analyze_dotnet.py — Scan decompiled .NET or polyglot source trees for license logic,
secret indicators (redacted with SHA-256 fingerprints), and protection patterns.

Writes both `analysis.json` (grouped legacy format) and `findings.json`
(normalized scanner findings consumed by `scripts/findings_aggregator.py`).

Usage:
    python analyze_dotnet.py decompiled/ --out analysis/
    python analyze_dotnet.py decompiled/ --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


SOURCE_SUFFIXES = {
    '.cs', '.py', '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.java', '.kt', '.rs', '.go', '.php', '.rb',
    '.json', '.yml', '.yaml', '.xml', '.config', '.txt', '.ini', '.toml',
}
SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build'}
MAX_FILE_BYTES = 2_000_000

LICENSE_PATTERNS = [
    (r'(?i)\bLicenseManager\b', 'LicenseManager class'),
    (r'(?i)\bTrialCheck\b|\bCheckTrial\b|\bisTrial\b', 'Trial validation'),
    (r'(?i)\bExpiryDate\b|\bExpiration\b|\bValidUntil\b', 'Expiry check'),
    (r'(?i)\bActivation(?:Key|Code)\b|\bSerial(?:Number|Key)\b', 'Activation key'),
    (r'(?i)\bHWID\b|\bMachineId\b|\bMachineGuid\b|\bGetDeviceId\b', 'Hardware ID binding'),
    (r'(?i)\bRegistry\.(Get|Set)Value\b.*(?:License|Key|Serial|Activation)', 'Registry license storage'),
    (r'(?i)HttpClient.*(?:license|activate|verify|register)', 'License server call'),
    (r'(?i)\bIsRegistered\b|\bIsActivated\b|\bIsLicensed\b', 'License status check'),
    (r'(?i)\bMaxTrialDays\b|\bTrialPeriod\b|\bDaysRemaining\b', 'Trial period'),
    (r'(?i)\bCheckLicense\b|\bValidateLicense\b|\bVerifyLicense\b', 'License validation method'),
]

SECRET_PATTERNS = [
    (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']([^"\']{8,})["\']', 'API Key'),
    (r'(?i)(?:secret|token|password|passwd|private[_-]?key)\s*[=:]\s*["\']([^"\']{8,})["\']', 'Secret/Token'),
    (r'(?i)(?:connection[_-]?string|connstr)\s*[=:]\s*["\']([^"\']{10,})["\']', 'Connection string'),
    (r'["\'](eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*)?)["\']', 'JWT Token'),
    (r'\b(AKIA[0-9A-Z]{16})\b', 'AWS Access Key'),
    (r'\b(AIza[A-Za-z0-9_-]{35})\b', 'Google API Key'),
    (r'\b(sk[-_](?:live|test)[-_][A-Za-z0-9]{16,})\b', 'Stripe API Key'),
    (r'\b(gh[pousr]_[A-Za-z0-9_]{20,})\b', 'GitHub Token'),
    (r'(?i)(?:Bearer|Basic)\s+([A-Za-z0-9+/=_-]{20,})', 'Auth header'),
    (r'(https?://[^\s"\'<>]{10,}(?:api|auth|license|activate)[^\s"\'<>]*)', 'API endpoint'),
]

PROTECTION_PATTERNS = [
    (r'Assembly\.Load\s*\(\s*(?:byte|Convert)', 'Dynamic assembly loading (possible packer)'),
    (r'(?i)Decrypt(?:String|Method|Resource)', 'String/resource decryptor'),
    (r'[\x00-\x1f\x80-\x9f]{3,}', 'Unprintable names (obfuscation)'),
    (r'(?i)AntiTamper|AntiDebug|AntiDump', 'Protection module'),
    (r'Delegate\s*\(.*\)\s*;.*switch\s*\(', 'Delegate-based control flow (obfuscation)'),
    (r'(?i)costura\.', 'Costura.Fody embedded assembly'),
    (r'(?i)IsDebuggerPresent|Debugger\.IsAttached', 'Anti-debug check'),
]


def _sha_fp(raw: str) -> str:
    return hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()[:12]


def redact_secret_line(line: str, match: re.Match, description: str, max_context: int = 200) -> tuple[str, str | None]:
    """Redact captured secret value in `line` and return (redacted_context, fingerprint)."""
    if description == 'API endpoint':
        # Redact credentials/query secrets in URLs while keeping host/path structure
        cleaned = re.sub(r'([?&](?:key|api_key|token|secret|password)=)[^&#\s"\']+', r'\1<redacted>', line.strip())
        return cleaned[:max_context], None

    secret_val = match.group(1) if match.lastindex else match.group(0)
    fp = f"sha256:{_sha_fp(secret_val)}"
    redacted_line = line.replace(secret_val, f"<redacted:{fp}:len={len(secret_val)}>")
    return redacted_line.strip()[:max_context], fp


def scan_file(filepath: Path, patterns: list[tuple], redact_secrets: bool = False, max_context: int = 200) -> list[dict]:
    """Scan a single file against pattern list."""
    findings = []
    try:
        if filepath.stat().st_size > MAX_FILE_BYTES:
            return findings
        content = filepath.read_text(encoding='utf-8', errors='replace')
    except Exception:
        return findings

    for line_no, line in enumerate(content.splitlines(), 1):
        for pattern, description in patterns:
            m = re.search(pattern, line)
            if m:
                if redact_secrets:
                    ctx, fp = redact_secret_line(line, m, description, max_context=max_context)
                    rec = {
                        'file': str(filepath),
                        'line': line_no,
                        'pattern': description,
                        'context': ctx,
                    }
                    if fp:
                        rec['fingerprint'] = fp
                    findings.append(rec)
                else:
                    findings.append({
                        'file': str(filepath),
                        'line': line_no,
                        'pattern': description,
                        'context': line.strip()[:max_context],
                    })
    return findings


def iter_source_files(source_dir: Path) -> list[Path]:
    if source_dir.is_file():
        return [source_dir]
    out: list[Path] = []
    for p in source_dir.rglob('*'):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in SOURCE_SUFFIXES or p.name.startswith('.env'):
            out.append(p)
    return sorted(out)


def scan_directory(source_dir: Path) -> dict:
    """Scan all supported source files for license, secret, and protection patterns."""
    results = {
        'license': [],
        'secrets': [],
        'protection': [],
    }

    all_files = iter_source_files(source_dir)
    cs_count = sum(1 for p in all_files if p.suffix.lower() == '.cs')
    print(f"[*] Scanning {len(all_files)} files ({cs_count} .cs)")

    for filepath in all_files:
        results['license'].extend(scan_file(filepath, LICENSE_PATTERNS))
        results['secrets'].extend(scan_file(filepath, SECRET_PATTERNS, redact_secrets=True))
        results['protection'].extend(scan_file(filepath, PROTECTION_PATTERNS))

    return results


def to_normalized_findings(results: dict, base_dir: Path) -> dict:
    """Convert scan results into normalized findings.json for findings_aggregator.py."""
    items: list[dict] = []
    for sec in results.get('secrets', []):
        desc = sec.get('pattern', 'Secret/Token')
        is_endpoint = desc == 'API endpoint'
        sev = 'low' if is_endpoint else 'high'
        fp_note = f" ({sec['fingerprint']})" if sec.get('fingerprint') else ""
        try:
            rel_file = str(Path(sec['file']).relative_to(base_dir)).replace('\\', '/')
        except ValueError:
            rel_file = str(sec['file']).replace('\\', '/')
        items.append({
            'severity': sev,
            'category': 'endpoint' if is_endpoint else 'secret',
            'title': f"Hardcoded {desc} candidate{fp_note}",
            'file': rel_file,
            'line': sec.get('line', 1),
            'evidence': sec.get('context', ''),
            'recommendation': (
                'Review endpoint exposure and auth controls.'
                if is_endpoint else
                'Move secrets to environment variables or a secret manager and rotate exposed values.'
            ),
        })
    return {
        'skill': 'secrets-scan',
        'target': str(base_dir),
        'findings': items,
    }


def run_cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Analyze decompiled .NET or recovered source")
    ap.add_argument('source_dir', help='Directory or file to scan')
    ap.add_argument('--out', default='dotnet-analysis', help='Output directory')
    ap.add_argument('--json', action='store_true', help='Output as JSON only')
    args = ap.parse_args(argv)

    source_dir = Path(args.source_dir)
    if not source_dir.exists():
        print(f"[!] Not found: {source_dir}", file=sys.stderr)
        return 1

    results = scan_directory(source_dir)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / 'analysis.json').write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding='utf-8')
    base_dir = source_dir if source_dir.is_dir() else source_dir.parent
    (out_dir / 'findings.json').write_text(
        json.dumps(to_normalized_findings(results, base_dir), indent=2, ensure_ascii=False),
        encoding='utf-8',
    )

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return 0

    print(f"\n[+] Analysis complete:")
    print(f"    License patterns : {len(results['license'])}")
    print(f"    Secrets/tokens   : {len(results['secrets'])}")
    print(f"    Protection       : {len(results['protection'])}")
    print(f"    Report: {out_dir / 'analysis.json'}")
    print(f"    Findings: {out_dir / 'findings.json'}")

    if results['license']:
        print(f"\n[!] License logic found:")
        for f in results['license'][:10]:
            print(f"    {Path(f['file']).name}:{f['line']} — {f['pattern']}")

    if results['secrets']:
        print(f"\n[!] Secrets found (redacted):")
        for f in results['secrets'][:10]:
            fp = f" [{f['fingerprint']}]" if f.get('fingerprint') else ""
            print(f"    {Path(f['file']).name}:{f['line']} — {f['pattern']}{fp}")

    return 0


def main() -> int:
    return run_cli()


if __name__ == '__main__':
    raise SystemExit(main())
