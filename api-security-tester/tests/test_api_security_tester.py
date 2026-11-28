import base64
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "api-security-tester" / "scripts" / "test_api_security.py"


def _b64url(data: dict | bytes) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8") if isinstance(data, dict) else data
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def load_module():
    spec = importlib.util.spec_from_file_location("test_api_security_mod", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _MockApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # silence test logs
        return

    def do_GET(self):
        if self.path == "/openapi.json":
            spec_doc = {
                "openapi": "3.0.0",
                "info": {"title": "Demo API", "version": "1.0"},
                "servers": [{"url": "http://api.example.local"}],
                "paths": {
                    "/admin/users": {
                        "delete": {
                            "summary": "Delete user",
                            "security": [],
                            "responses": {"200": {"description": "deleted"}},
                        }
                    }
                },
            }
            body = json.dumps(spec_doc).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n:
            self.rfile.read(n)
        if self.path == "/graphql":
            body = json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class ApiSecurityTesterTests(unittest.TestCase):
    def test_jwt_audit_flags_alg_none_header_injection_and_redacts_token(self):
        mod = load_module()
        secret_claim = "super_sensitive_session_secret_999"
        jwt_none = f"{_b64url({'alg': 'none', 'typ': 'JWT', 'jku': 'https://evil.example/jwks.json'})}.{_b64url({'sub': 'admin', 'api_key': secret_claim})}.sigpart12345"
        findings = mod.audit_jwt(jwt_none)
        categories = {f["category"] for f in findings}
        self.assertIn("jwt-alg-none", categories)
        self.assertIn("jwt-header-injection", categories)
        self.assertIn("jwt-missing-exp", categories)
        dumped = json.dumps(findings)
        self.assertNotIn(jwt_none, dumped)
        self.assertNotIn(secret_claim, dumped)
        self.assertNotIn("sigpart12345", dumped)

    def test_openapi_static_audit_flags_unauthenticated_write_and_http_server(self):
        mod = load_module()
        spec_doc = {
            "openapi": "3.0.1",
            "servers": [{"url": "http://insecure.example.com/v1"}],
            "paths": {
                "/v1/users/{id}": {
                    "delete": {"responses": {"204": {"description": "ok"}}},
                    "patch": {
                        "security": [{"bearerAuth": []}],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "additionalProperties": True}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    },
                }
            },
        }
        findings = mod.audit_openapi_spec(spec_doc, source="openapi.json")
        cats = {f["category"] for f in findings}
        self.assertIn("openapi-cleartext-server", cats)
        self.assertIn("openapi-unauth-write", cats)
        self.assertIn("openapi-mass-assignment-schema", cats)

    def test_live_probe_requires_authorized_flag_then_detects_openapi_and_graphql_introspection(self):
        mod = load_module()
        with tempfile.TemporaryDirectory() as td:
            rc_unauth = mod.run_cli(["http://127.0.0.1:9", "--active", "--out", td])
            self.assertEqual(rc_unauth, 2)

            srv = HTTPServer(("127.0.0.1", 0), _MockApiHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                out_dir = Path(td) / "live"
                rc = mod.run_cli([f"http://127.0.0.1:{port}", "--active", "--authorized", "--out", str(out_dir)])
                self.assertEqual(rc, 0)
                data = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
                cats = {f["category"] for f in data["findings"]}
                self.assertIn("exposed-openapi", cats)
                self.assertIn("graphql-introspection", cats)
                self.assertTrue((out_dir / "FINDINGS.md").is_file())
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
