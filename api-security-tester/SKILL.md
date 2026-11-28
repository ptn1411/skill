---
name: api-security-tester
description: "Use when performing authorized REST, GraphQL, OpenAPI/Swagger, or JWT security testing, including offline JWT header/claim auditing, OpenAPI authentication and mass-assignment schema review, exposed API spec detection, and GraphQL introspection checks."
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, WebFetch, WebSearch
---

# API, JWT & GraphQL Security Tester

## Purpose

Test authorized REST APIs, GraphQL endpoints, OpenAPI/Swagger specifications,
and JWT tokens for authentication, authorization, specification-exposure, and
schema-design flaws under [MASTER_POLICY.md](../MASTER_POLICY.md) and
[AUDIT-METHOD.md](../AUDIT-METHOD.md).

Complements `web-app-scanner` (HTML/transport/injection recon) and
`web-logic-auditor` (multi-principal IDOR/BOLA and race conditions).

## Workflow

1. **Offline JWT Security Audit** (no network traffic, safe on captured tokens; raw tokens and sensitive claims are SHA-256 redacted):

```powershell
python api-security-tester\scripts\test_api_security.py --jwt "<JWT>" --out output\api-jwt
```

2. **Offline OpenAPI / Swagger Specification Audit** (flags cleartext `http://` servers, unauthenticated state-changing/admin endpoints, and `additionalProperties: true` mass-assignment schemas):

```powershell
python api-security-tester\scripts\test_api_security.py --openapi openapi.json --out output\api-spec
```

3. **Authorized Live API & GraphQL Probing** (`--authorized` required for `--active`; checks API headers, permissive CORS, rate-limit headers, exposed `/openapi.json` / `/swagger.json` / `/v3/api-docs`, and `/graphql` introspection):

```powershell
python api-security-tester\scripts\test_api_security.py https://api.example.com --active --authorized --out output\api
```

4. Chain discovered endpoints into `web-logic-auditor` (`authz_diff.py` for BOLA/BFLA, `race_probe.py` for idempotency) and validate aggregated output with `scripts/validate_findings.py`.

## Outputs

- `findings.json` — normalized candidate findings (`severity`, `category`, `title`, `file`/`url`, `evidence`, `recommendation`) ready for `scripts/findings_aggregator.py`
- `FINDINGS.md` — human-readable severity-ranked API security report and defensive remediation steps

## Anti-Patterns

- Running `--active` live endpoint probes without `--authorized` and explicit target authorization.
- Logging raw JWT strings, signatures, Bearer headers, or secret claims in `findings.json` or `FINDINGS.md`.
- Treating an OpenAPI spec's missing `security` field as `confirmed` before verifying the live route actually accepts unauthenticated requests (`AUDIT-METHOD.md` §2).
