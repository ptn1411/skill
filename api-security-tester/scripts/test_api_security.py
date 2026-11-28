#!/usr/bin/env python3
"""
test_api_security.py — Authorized REST, GraphQL, OpenAPI/Swagger & JWT security tester.

100% Python standard library. Supports:
  1. Offline JWT header/claim auditing (with strict SHA-256 token & claim redaction)
  2. Static OpenAPI 3.x / Swagger 2.0 specification auditing
  3. Passive & authorized active (`--active --authorized`) live API/GraphQL checks

Writes `findings.json` (compatible with `scripts/findings_aggregator.py`) and `FINDINGS.md`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import ssl
import sys
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPSHandler, Request, build_opener

SKILL = "api-security-tester"
UA = "api-security-tester/1.0 (authorized-audit)"
TIMEOUT = 15

SENSITIVE_CLAIM_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "private_key", "access_key", "client_secret", "ssn", "credit_card",
    "refresh_token", "pin",
}
WRITE_METHODS = {"post", "put", "patch", "delete"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
OPENAPI_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
)
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sha_fp(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _make_finding(
    severity: str,
    category: str,
    title: str,
    target_ref: str,
    evidence: str,
    recommendation: str,
) -> dict[str, Any]:
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "file": target_ref,
        "url": target_ref if target_ref.startswith(("http://", "https://")) else "",
        "evidence": evidence,
        "recommendation": recommendation,
    }


# --- 1. JWT Offline Security Audit -------------------------------------------

def audit_jwt(raw_token: str, source_label: str = "jwt-input") -> list[dict[str, Any]]:
    """Audit a JWT string without ever recording the raw token, signature, or secret claims."""
    token = raw_token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    fp = f"sha256:{_sha_fp(token)}"
    ref = f"{source_label}#{fp}"
    parts = token.split(".")
    if len(parts) not in (2, 3):
        return [
            _make_finding(
                "info",
                "jwt-malformed",
                "Input is not a standard compact JWT",
                ref,
                f"Expected 2 or 3 dot-separated segments, got {len(parts)} ({fp}).",
                "Provide a compact JWS token (header.payload.signature).",
            )
        ]

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", "replace"))
    except Exception as exc:
        return [
            _make_finding(
                "info",
                "jwt-decode-error",
                "Could not decode JWT header/payload",
                ref,
                f"Decode failed for {fp}: {type(exc).__name__}",
                "Verify base64url encoding of the token.",
            )
        ]

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return []

    findings: list[dict[str, Any]] = []
    alg = str(header.get("alg", "")).strip()
    sig_present = len(parts) == 3 and bool(parts[2].strip())

    if alg.lower() == "none" or not alg or not sig_present:
        findings.append(
            _make_finding(
                "critical",
                "jwt-alg-none",
                "Unsigned JWT or alg=none accepted/issued",
                ref,
                f"header.alg={alg!r}, signature_present={sig_present} ({fp})",
                "Enforce an explicit server-side algorithm allowlist (e.g., EdDSA, ES256, RS256) and reject 'none' or empty signatures.",
            )
        )
    elif alg.upper() in ("HS256", "HS384", "HS512"):
        findings.append(
            _make_finding(
                "low",
                "jwt-symmetric-alg",
                f"Symmetric HMAC JWT ({alg}) — verify key entropy and algorithm pinning",
                ref,
                f"header.alg={alg!r} ({fp})",
                "Ensure HMAC signing secrets are >= 256 random bits and pin allowed algorithms in the verifier to prevent RS256->HS256 key confusion.",
            )
        )

    for hdr_key in ("jku", "x5u", "jwk"):
        if hdr_key in header:
            findings.append(
                _make_finding(
                    "high",
                    "jwt-header-injection",
                    f"Dynamic key-reference header '{hdr_key}' present in JWT",
                    ref,
                    f"header contains '{hdr_key}' ({fp})",
                    "Do not trust client-supplied jku/x5u/jwk headers; resolve verification keys strictly from a pinned server-side keystore.",
                )
            )

    kid = header.get("kid")
    if isinstance(kid, str) and re.search(r"(\.\.|/|\\|'|\"|;|\s)", kid):
        findings.append(
            _make_finding(
                "high",
                "jwt-header-injection",
                "Suspicious characters in JWT 'kid' header (traversal/SQLi vector)",
                ref,
                f"header.kid contains path/query metacharacters (len={len(kid)}, {fp})",
                "Validate 'kid' against a strict alphanumeric allowlist before key lookup.",
            )
        )

    now = int(time.time())
    if "exp" not in payload:
        findings.append(
            _make_finding(
                "medium",
                "jwt-missing-exp",
                "JWT payload has no expiration ('exp') claim",
                ref,
                f"claim keys={sorted(payload.keys())} ({fp})",
                "Issue short-lived access tokens with mandatory 'exp' validation.",
            )
        )
    else:
        try:
            exp_val = int(payload["exp"])
            iat_val = int(payload.get("iat", now))
            if exp_val < now:
                findings.append(
                    _make_finding(
                        "info",
                        "jwt-expired",
                        "Captured JWT is expired — test whether server still accepts expired tokens",
                        ref,
                        f"exp={exp_val} < current_epoch ({fp})",
                        "Confirm server-side verifier enforces 'exp' with bounded clock skew.",
                    )
                )
            if exp_val - iat_val > 30 * 86400:
                findings.append(
                    _make_finding(
                        "medium",
                        "jwt-excessive-ttl",
                        "JWT lifetime exceeds 30 days",
                        ref,
                        f"ttl_days={(exp_val - iat_val) // 86400} ({fp})",
                        "Shorten access-token lifetime (5–60 minutes) and rotate refresh tokens.",
                    )
                )
        except (TypeError, ValueError):
            pass

    missing_ctx = [c for c in ("iss", "aud") if c not in payload]
    if missing_ctx:
        findings.append(
            _make_finding(
                "low",
                "jwt-missing-audience-issuer",
                f"JWT missing {', '.join(missing_ctx)} binding claim(s)",
                ref,
                f"missing={missing_ctx} ({fp})",
                "Bind tokens to explicit issuer ('iss') and audience ('aud') claims to prevent cross-service token replay.",
            )
        )

    leaked_keys = sorted(k for k in payload if k.lower() in SENSITIVE_CLAIM_KEYS)
    if leaked_keys:
        findings.append(
            _make_finding(
                "high",
                "jwt-sensitive-claim",
                f"Sensitive field(s) embedded in base64-readable JWT payload: {', '.join(leaked_keys)}",
                ref,
                f"redacted sensitive claim keys={leaked_keys} ({fp})",
                "Remove secrets/credentials/PII from JWT claims; JWT payloads are base64url-encoded, not encrypted.",
            )
        )

    return findings


# --- 2. OpenAPI / Swagger Static Specification Audit -------------------------

def _schema_allows_mass_assignment(schema: Any) -> bool:
    if not isinstance(schema, dict):
        return False
    if schema.get("additionalProperties") is True:
        return True
    if schema.get("type") == "object" and not schema.get("properties") and schema.get("additionalProperties") is not False:
        return True
    return False


def audit_openapi_spec(spec: dict[str, Any], source: str = "openapi.json") -> list[dict[str, Any]]:
    """Audit an OpenAPI 3.x or Swagger 2.0 dictionary for common API security weaknesses."""
    if not isinstance(spec, dict):
        return []

    findings: list[dict[str, Any]] = []
    global_sec = spec.get("security")

    # Server / scheme transport checks
    servers = spec.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            url = str(srv.get("url", "")) if isinstance(srv, dict) else ""
            if url.lower().startswith("http://") and not any(
                h in url.lower() for h in ("localhost", "127.0.0.1")
            ):
                findings.append(
                    _make_finding(
                        "medium",
                        "openapi-cleartext-server",
                        "OpenAPI server URL uses cleartext HTTP",
                        source,
                        f"servers.url={url}",
                        "Serve all production API traffic exclusively over HTTPS (TLS >= 1.2) and enforce HSTS.",
                    )
                )
    schemes = spec.get("schemes")
    if isinstance(schemes, list) and "http" in [str(s).lower() for s in schemes]:
        findings.append(
            _make_finding(
                "medium",
                "openapi-cleartext-server",
                "Swagger 2.0 specification permits cleartext 'http' scheme",
                source,
                f"schemes={schemes}",
                "Restrict Swagger 'schemes' to ['https'].",
            )
        )

    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return findings

    for route, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            m_low = method.lower()
            if m_low not in HTTP_METHODS or not isinstance(op, dict):
                continue

            eff_sec = op.get("security", global_sec)
            is_sensitive = m_low in WRITE_METHODS or any(
                seg in route.lower() for seg in ("/admin", "/internal", "/debug", "/users", "/Export")
            )
            # Flag unauthenticated state-changing / privileged routes (skip login/register/health/public auth routes)
            is_auth_bootstrap = any(
                seg in route.lower() for seg in ("/login", "/signin", "/signup", "/register", "/token", "/oauth", "/health", "/webhook")
            )
            if is_sensitive and not is_auth_bootstrap and not eff_sec:
                findings.append(
                    _make_finding(
                        "high",
                        "openapi-unauth-write",
                        f"Unauthenticated privileged or state-changing operation: {m_low.upper()} {route}",
                        f"{source}:{route}",
                        f"effective security={eff_sec!r} on {m_low.upper()} {route}",
                        "Require explicit authentication/authorization security schemes on state-changing and admin endpoints.",
                    )
                )

            if m_low in WRITE_METHODS:
                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content", {})
                    if isinstance(content, dict):
                        for media_obj in content.values():
                            if isinstance(media_obj, dict) and _schema_allows_mass_assignment(media_obj.get("schema")):
                                findings.append(
                                    _make_finding(
                                        "medium",
                                        "openapi-mass-assignment-schema",
                                        f"Write schema allows arbitrary/unbounded properties: {m_low.upper()} {route}",
                                        f"{source}:{route}",
                                        "requestBody schema sets additionalProperties=true or omits explicit properties.",
                                        "Define strict allowlisted DTO properties and set additionalProperties: false on write schemas.",
                                    )
                                )
                                break

    return findings


# --- 3. Live Authorized API & GraphQL Probing --------------------------------

def _opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return build_opener(HTTPSHandler(context=ctx))


def _request(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None):
    req = Request(url, method=method, data=body, headers={"User-Agent": UA, **(headers or {})})
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            raw = resp.read(300_000).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw, None
    except HTTPError as exc:
        try:
            raw = exc.read(300_000).decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in (exc.headers or {}).items()}
            code = exc.code
        except Exception:
            raw = ""
            hdrs = {}
            code = exc.code
        finally:
            exc.close()
        return code, hdrs, raw, None
    except (URLError, ssl.SSLError, OSError, ValueError) as exc:
        return None, {}, "", str(exc)


def probe_live_api(base_url: str, headers: dict[str, str], active: bool = False) -> list[dict[str, Any]]:
    """Run passive API header checks and (when active=True) OpenAPI/GraphQL discovery."""
    findings: list[dict[str, Any]] = []
    base = base_url.rstrip("/")

    status, resp_headers, _, err = _request(base_url, "GET", headers=headers)
    if status is None and err:
        findings.append(
            _make_finding("info", "connectivity", "API base URL unreachable", base_url, err, "Verify host/port reachability.")
        )
        if not active:
            return findings
    elif status is not None:
        if resp_headers.get("x-content-type-options", "").lower() != "nosniff":
            findings.append(
                _make_finding(
                    "low",
                    "api-headers",
                    "API response missing X-Content-Type-Options: nosniff",
                    base_url,
                    f"HTTP {status} without X-Content-Type-Options: nosniff",
                    "Return 'X-Content-Type-Options: nosniff' on all JSON/API responses.",
                )
            )
        if not any(k in resp_headers for k in ("ratelimit-limit", "x-ratelimit-limit", "retry-after")):
            findings.append(
                _make_finding(
                    "low",
                    "api-rate-limit-headers",
                    "No rate-limit headers observed on API response",
                    base_url,
                    f"HTTP {status} without RateLimit-*/X-RateLimit-* headers",
                    "Enforce per-principal/IP rate limiting on API and authentication routes (OWASP API4:2023).",
                )
            )

    if not active:
        return findings

    # Active check 1: Exposed OpenAPI / Swagger specifications
    for path in OPENAPI_PATHS:
        url = base + path
        st, hdrs, body, _ = _request(url, "GET", headers=headers)
        if st == 200 and body and ("openapi" in body[:500].lower() or "swagger" in body[:500].lower()):
            try:
                spec_doc = json.loads(body)
            except Exception:
                continue
            if isinstance(spec_doc, dict) and ("paths" in spec_doc or "openapi" in spec_doc or "swagger" in spec_doc):
                findings.append(
                    _make_finding(
                        "medium",
                        "exposed-openapi",
                        f"Publicly reachable OpenAPI/Swagger specification at {path}",
                        url,
                        f"HTTP 200 JSON spec ({len(spec_doc.get('paths', {}))} path(s))",
                        "Restrict API documentation/schema endpoints in production or gate them behind authentication.",
                    )
                )
                findings.extend(audit_openapi_spec(spec_doc, source=url))
                break

    # Active check 2: GraphQL Introspection enabled
    gql_payload = json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")
    gql_headers = {**headers, "Content-Type": "application/json"}
    candidates = [base_url] if base_url.rstrip("/").endswith("graphql") else [base + p for p in GRAPHQL_PATHS]
    for url in candidates:
        st, _, body, _ = _request(url, "POST", headers=gql_headers, body=gql_payload)
        if st == 200 and '"__schema"' in body:
            findings.append(
                _make_finding(
                    "medium",
                    "graphql-introspection",
                    f"GraphQL introspection enabled at {url}",
                    url,
                    "POST {__schema{types{name}}} returned full schema type list.",
                    "Disable GraphQL introspection in production and enforce query depth/complexity limits.",
                )
            )
            break

    return findings


# --- Reporting & CLI ---------------------------------------------------------

def parse_headers(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if ":" in item:
            k, v = item.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def write_reports(target: str, findings: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    sorted_findings = sorted(findings, key=lambda f: SEV_ORDER.get(f.get("severity", "low"), 9))
    payload = {
        "skill": SKILL,
        "target": target,
        "summary": {
            "total": len(sorted_findings),
            "non_info": sum(1 for f in sorted_findings if f.get("severity") != "info"),
        },
        "findings": sorted_findings,
    }
    (out_dir / "findings.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        f"# API Security Test Report — {target}",
        "",
        f"- Skill: `{SKILL}`",
        f"- Findings: {payload['summary']['total']} ({payload['summary']['non_info']} non-info)",
        "",
        "## Findings",
        "",
    ]
    if not sorted_findings:
        lines.append("No issues detected.")
    else:
        lines.extend(["| Severity | Category | Title | Target | Evidence |", "|---|---|---|---|---|"])
        for f in sorted_findings:
            ev = str(f.get("evidence", "")).replace("|", "\\|")[:120]
            loc = str(f.get("file") or f.get("url") or "").replace("|", "\\|")[:80]
            lines.append(f"| {f['severity']} | {f['category']} | {f['title']} | {loc} | {ev} |")
        lines.extend(["", "## Defensive Remediations", ""])
        seen_recs: set[str] = set()
        for f in sorted_findings:
            rec = f.get("recommendation", "")
            if rec and rec not in seen_recs:
                seen_recs.add(rec)
                lines.append(f"- **{f['category']}**: {rec}")

    (out_dir / "FINDINGS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Authorized REST, GraphQL, OpenAPI & JWT security tester.")
    ap.add_argument("url", nargs="?", help="Target API base URL (http(s)://...).")
    ap.add_argument("--jwt", help="JWT string (or 'Bearer ...') to audit offline.")
    ap.add_argument("--jwt-file", help="Path to a file containing a JWT string.")
    ap.add_argument("--openapi", help="Local path or http(s) URL to an OpenAPI/Swagger JSON specification.")
    ap.add_argument("--header", action="append", default=[], help="Extra request header 'Name: value' (repeatable).")
    ap.add_argument("--active", action="store_true",
                    help="Run non-destructive OpenAPI & GraphQL discovery probes (requires --authorized).")
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm target authorization (required for --active or remote --openapi URL).")
    ap.add_argument("--out", default="output/api", help="Output directory (default: output/api).")
    ap.add_argument("--check", action="store_true", help="Verify environment readiness.")
    args = ap.parse_args(argv)

    if args.check:
        print("[+] api-security-tester ready (100% Python stdlib).")
        return 0

    if not any((args.url, args.jwt, args.jwt_file, args.openapi)):
        ap.error("Provide at least one of: <url>, --jwt, --jwt-file, or --openapi.")

    remote_openapi = bool(args.openapi and args.openapi.lower().startswith(("http://", "https://")))
    if (args.active or remote_openapi) and not args.authorized:
        print("[!] Active API probing / remote spec fetch requires --authorized.", file=sys.stderr)
        return 2

    findings: list[dict[str, Any]] = []
    target_desc_parts: list[str] = []
    hdrs = parse_headers(args.header)

    # Audit any JWT provided directly, from file, or inside Authorization: Bearer <jwt>
    if args.jwt:
        target_desc_parts.append("jwt-cli")
        findings.extend(audit_jwt(args.jwt, source_label="cli-jwt"))
    if args.jwt_file:
        p = Path(args.jwt_file)
        if not p.is_file():
            print(f"[!] JWT file not found: {p}", file=sys.stderr)
            return 1
        target_desc_parts.append(str(p))
        findings.extend(audit_jwt(p.read_text(encoding="utf-8", errors="replace"), source_label=p.name))
    for k, v in hdrs.items():
        if k.lower() == "authorization" and v.lower().startswith("bearer ") and v.count(".") >= 2:
            findings.extend(audit_jwt(v, source_label="authorization-header"))

    # Audit OpenAPI spec (local file or authorized remote URL)
    if args.openapi:
        target_desc_parts.append(args.openapi)
        if remote_openapi:
            st, _, body, err = _request(args.openapi, "GET", headers=hdrs)
            if st != 200 or not body:
                print(f"[!] Failed to fetch OpenAPI URL ({st}): {err or 'empty'}", file=sys.stderr)
                return 1
            spec_doc = json.loads(body)
        else:
            op_path = Path(args.openapi)
            if not op_path.is_file():
                print(f"[!] OpenAPI file not found: {op_path}", file=sys.stderr)
                return 1
            spec_doc = json.loads(op_path.read_text(encoding="utf-8", errors="replace"))
        findings.extend(audit_openapi_spec(spec_doc, source=args.openapi))

    # Audit live API base URL
    if args.url:
        parsed = urlparse(args.url)
        if parsed.scheme not in ("http", "https"):
            ap.error("URL must start with http:// or https://")
        target_desc_parts.append(args.url)
        findings.extend(probe_live_api(args.url, headers=hdrs, active=args.active))

    out_dir = Path(args.out)
    target_label = ", ".join(target_desc_parts) or "api-audit"
    write_reports(target_label, findings, out_dir)
    real = sum(1 for f in findings if f.get("severity") != "info")
    print(f"[+] {real} non-info finding(s). Report: {out_dir / 'FINDINGS.md'}")
    return 0


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
