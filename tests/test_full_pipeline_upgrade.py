import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class FullPipelineUpgradeTests(unittest.TestCase):
    def test_aggregator_harvests_electron_apk_web_recon_and_api_tester_outputs(self):
        agg = _load("agg_upgrade", "scripts/findings_aggregator.py")
        val = _load("val_upgrade", "scripts/validate_findings.py")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)

            # 1. electron-app-analyzer shape: file_findings dict
            elec = out / "electron-analysis"
            elec.mkdir()
            (elec / "electron_analysis.json").write_text(
                json.dumps({
                    "root": "app",
                    "file_findings": {
                        "main.js": ["nodeIntegration enabled", "contextIsolation disabled"],
                    },
                }),
                encoding="utf-8",
            )

            # 2. android-apk-pentester shape: apk_analysis.json
            apk = out / "android-apk-analysis"
            apk.mkdir()
            (apk / "apk_analysis.json").write_text(
                json.dumps({
                    "file": "demo.apk",
                    "dangerous_permissions": [
                        {"permission": "android.permission.READ_SMS", "description": "Read SMS messages"}
                    ],
                    "interesting_strings": {
                        "api_keys": [
                            {"type": "google-api-key", "fingerprint": "sha256:abcdef123456", "length": 39}
                        ]
                    },
                }),
                encoding="utf-8",
            )

            # 3. web_recon shape: url + detail (no 'file' key)
            web = out / "web-1"
            web.mkdir()
            (web / "findings.json").write_text(
                json.dumps({
                    "url": "https://app.example.com",
                    "status": 200,
                    "findings": [
                        {
                            "severity": "high",
                            "category": "xss",
                            "title": "Reflected XSS candidate in 'q'",
                            "detail": "Injected markup reflected unencoded.",
                            "url": "https://app.example.com/search?q=probe",
                        }
                    ],
                }),
                encoding="utf-8",
            )

            # 4. api-security-tester shape
            api = out / "api"
            api.mkdir()
            (api / "findings.json").write_text(
                json.dumps({
                    "skill": "api-security-tester",
                    "findings": [
                        {
                            "severity": "medium",
                            "category": "graphql-introspection",
                            "title": "GraphQL introspection enabled",
                            "file": "https://api.example.com/graphql",
                            "evidence": "Returned __schema",
                            "recommendation": "Disable introspection",
                        }
                    ],
                }),
                encoding="utf-8",
            )

            path, summary = agg.write_findings(out)
            records = json.loads(path.read_text(encoding="utf-8"))
            skills_seen = {r["skill"] for r in records}
            self.assertIn("electron-app-analyzer", skills_seen)
            self.assertIn("android-apk-pentester", skills_seen)
            self.assertIn("web-app-scanner", skills_seen)
            self.assertIn("api-security-tester", skills_seen)
            self.assertGreaterEqual(summary["total"], 5)
            self.assertEqual(val.validate(records), [])

    def test_orchestrate_records_sha256_on_file_target(self):
        orch = _load("orch_sha", "scripts/orchestrate.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sample = root / "tiny.bin"
            payload = b"MZ\x90\x00demo-binary-bytes"
            sample.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()

            out_dir = root / "out"
            report = orch.execute_mission(str(sample), out_dir)
            orch.write_report(report, out_dir)

            self.assertEqual(report.target_sha256, expected_sha)
            report_md = (out_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn(expected_sha, report_md)
            self.assertTrue(report.findings_summary.get("schema_valid"))

    def test_orchestrate_source_repo_runs_deploy_and_openapi_audits_and_validates(self):
        orch = _load("orch_repo", "scripts/orchestrate.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "webapp"
            repo.mkdir()
            (repo / ".env.production").write_text("JWT_SECRET=shortsecret\n", encoding="utf-8")
            (repo / "package.json").write_text(
                json.dumps({"name": "demo-web", "version": "1.0.0", "dependencies": {"react": "18.2.0"}}),
                encoding="utf-8",
            )
            (repo / "openapi.json").write_text(
                json.dumps({
                    "openapi": "3.0.0",
                    "servers": [{"url": "http://api.demo.example.com"}],
                    "paths": {
                        "/admin/purge": {"post": {"responses": {"200": {"description": "ok"}}}}
                    },
                }),
                encoding="utf-8",
            )

            out_dir = root / "out"
            report = orch.execute_mission(str(repo), out_dir)
            skills_run = {p.skill for p in report.phases}
            self.assertIn("web-app-scanner", skills_run)
            self.assertIn("api-security-tester", skills_run)
            self.assertIn("sbom-supply-chain-auditor", skills_run)
            self.assertTrue(report.findings_summary.get("schema_valid"))
            self.assertGreater(report.findings_summary.get("total", 0), 0)

    def test_full_assess_rejects_active_without_authorized_and_extracts_cves(self):
        fa = _load("full_assess_upgrade", "scripts/full_assess.py")
        with tempfile.TemporaryDirectory() as td:
            rc = fa.run_cli(["https://example.com", "--active", "--out", td])
            self.assertEqual(rc, 2)

            nmap_dir = Path(td) / "nmap"
            nmap_dir.mkdir(parents=True)
            (nmap_dir / "findings.json").write_text(
                json.dumps({
                    "hosts": [],
                    "findings": [
                        {"severity": "critical", "title": "OpenSSH regreSSHion CVE-2024-6387 and CVE-2021-44228"}
                    ],
                }),
                encoding="utf-8",
            )
            cves = fa.cves_from_nmap(Path(td))
            self.assertEqual(cves, ["CVE-2021-44228", "CVE-2024-6387"])


if __name__ == "__main__":
    unittest.main()
