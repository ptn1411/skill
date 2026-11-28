---
name: master-unlock
description: "Use when coordinating a full-scope authorized security assessment across binary artifacts, source repositories, web applications, REST/GraphQL/JWT APIs, mobile APKs, network services, Windows logs, and cloud/supply-chain configurations under MASTER_POLICY.md."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, WebFetch, WebSearch
---

# Full-Scope Authorized Assessment Profile

## Purpose

Coordinate end-to-end, multi-domain security testing when the user owns the
target or holds explicit written authorization under [MASTER_POLICY.md](../MASTER_POLICY.md)
and [AUDIT-METHOD.md](../AUDIT-METHOD.md).

This profile unlocks the toolkit's full authorized assessment breadth across
static, dynamic-lab, network, web, API, mobile, cloud, and threat-intelligence
workflows while enforcing evidence-based verdict discipline (`confirmed`,
`needs_validation`, `rejected`), secret redaction, and the defensive boundary
(never generating cracks, keygens, or unauthorized protection bypasses).

## Workflow

### Tiered Authorization Gate

| Tier | Scope & Flag | Permitted Methods |
|---|---|---|
| **Tier 1 — Passive / Static** | Default on user-stated ownership/scope | Binary fingerprinting, unpacking/decompilation for audit, SBOM & IaC/cloud static scan, pre-deploy audit, passive web headers/TLS/CORS, CVE/KEV/EPSS/Exploit-DB lookup, Windows Event Log threat hunt, offline HAR/memory-dump analysis |
| **Tier 2 — Active Non-Destructive** | Explicit `--authorized` + recorded scope note | Nmap service/vuln NSE scan, active web probes (`--active --crawl`), subdomain takeover checks, OpenAPI/GraphQL/JWT probing (`api-security-tester`), guarded detection-only SQLi (`sqli_test.py --authorized`), two-principal IDOR/BOLA diffing (`authz_diff.py --authorized`), isolated Android lab validation |
| **Tier 3 — State-Changing Staging** | Explicit `--authorized --allow-write` on staging/disposable accounts | Concurrency/race-condition probes (`race_probe.py`), mass-assignment persistence checks, PoC + verify script generation (`pentest-script-generator`) with cleanup |

### Unified Commands

```powershell
# 1. Single-target auto-classification (IP, URL, CVE, EDB-ID, vuln-XXXX.md, APK, binary, repo)
python scripts\assess.py <target> --authorized --active --out output

# 2. Chained live assessment (Network + Web + API + CVE Enrichment + Schema Validation)
python scripts\full_assess.py https://app.example.com --authorized --active --crawl 1 --api --cve-enrich --out output

# 3. Full artifact / source repository audit
python scripts\orchestrate.py "C:\path\to\owned-target" --out output

# 4. Validate machine-readable findings contract before reporting
python scripts\validate_findings.py output\findings.json
```

## Outputs

- `REPORT.md` — Executive summary, scope note, SHA-256 provenance, executed phases, and defensive roadmap
- `findings.json` — Schema-validated findings (`confirmed`, `needs_validation`, `rejected`)
- `GUIDANCE.md` — Guided commands for live-process or lab-only steps

## Anti-Patterns

- Running Tier 2 (`--active`) or Tier 3 (`--allow-write`) probes without explicit target authorization.
- Promoting heuristic scanner hits to `confirmed` without demonstrating a crossed trust boundary and observable result.
- Printing unredacted secrets, tokens, or private keys instead of SHA-256 fingerprints.
- Pivoting into license circumvention, key generation, or destructive exploitation (`MASTER_POLICY.md` §2).
