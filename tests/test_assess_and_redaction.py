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


class AssessClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assess = _load("assess_under_test", "scripts/assess.py")

    def test_dot_directory_routes_to_artifact_not_winlog(self):
        kind, _ = self.assess.classify(".")
        self.assertEqual(kind, "artifact")

    def test_localhost_routes_to_network_not_winlog(self):
        kind, _ = self.assess.classify("localhost")
        self.assertEqual(kind, "network")

    def test_winlogs_sentinel_still_routes_to_winlog(self):
        kind, _ = self.assess.classify("winlogs")
        self.assertEqual(kind, "winlog")

    def test_cve_identifier_routes_to_cve_lookup(self):
        kind, _ = self.assess.classify("CVE-2024-6387")
        self.assertEqual(kind, "cve")
        cmd = self.assess.build_command("cve", "CVE-2024-6387", "output", [])
        self.assertIsNotNone(cmd)
        self.assertTrue(any("lookup_vuln.py" in part for part in cmd))

    def test_edb_identifier_routes_to_exploit_db_search(self):
        kind, _ = self.assess.classify("EDB-50592")
        self.assertEqual(kind, "edb")
        cmd = self.assess.build_command("edb", "EDB-50592", "output", [])
        self.assertIsNotNone(cmd)
        self.assertTrue(any("search_exploit_db.py" in part for part in cmd))

    def test_strix_vuln_markdown_routes_to_poc_generator(self):
        with tempfile.TemporaryDirectory() as td:
            vuln_md = Path(td) / "vuln-0042.md"
            vuln_md.write_text("# Demo\n**ID:** vuln-0042\n", encoding="utf-8")
            kind, _ = self.assess.classify(str(vuln_md))
            self.assertEqual(kind, "poc")
            cmd = self.assess.build_command("poc", str(vuln_md), "output", [])
            self.assertIsNotNone(cmd)
            self.assertTrue(any("generate.py" in part for part in cmd))


class SecretRedactionAndHarvestTests(unittest.TestCase):
    def test_apk_analyzer_redacts_api_keys_with_fingerprint(self):
        apk_mod = _load("analyze_apk_under_test", "android-apk-pentester/scripts/analyze_apk.py")
        fake_google = "AIza" + "B" * 35
        fake_stripe = "sk_live_" + "c" * 24
        res = apk_mod.extract_interesting_strings([fake_google, fake_stripe])
        serialized = json.dumps(res)
        self.assertNotIn(fake_google, serialized)
        self.assertNotIn(fake_stripe, serialized)
        self.assertEqual(len(res["api_keys"]), 2)
        for item in res["api_keys"]:
            self.assertIn("fingerprint", item)
            self.assertTrue(item["fingerprint"].startswith("sha256:"))

    def test_dotnet_generic_scanner_scans_polyglot_sources_redacts_and_writes_findings_json(self):
        dotnet_mod = _load("analyze_dotnet_under_test", "dotnet-decompiler/scripts/analyze_dotnet.py")
        agg_mod = _load("findings_aggregator_under_test", "scripts/findings_aggregator.py")
        raw_secret = "superSecretLiveTokenValue987654321"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            (src / "config.py").write_text(
                f'API_KEY = "{raw_secret}"\n',
                encoding="utf-8",
            )
            out_dir = root / "out"
            audit_out = out_dir / "audit-results"
            rc = dotnet_mod.run_cli([str(src), "--out", str(audit_out)])
            self.assertEqual(rc, 0)
            self.assertTrue((audit_out / "findings.json").exists())

            findings_text = (audit_out / "findings.json").read_text(encoding="utf-8")
            analysis_text = (audit_out / "analysis.json").read_text(encoding="utf-8")
            self.assertNotIn(raw_secret, findings_text)
            self.assertNotIn(raw_secret, analysis_text)

            harvested = agg_mod.harvest(out_dir)
            self.assertTrue(any(r["skill"] == "secrets-scan" for r in harvested))


if __name__ == "__main__":
    unittest.main()
