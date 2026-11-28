import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

CORE_SKILL_DIRS = [
    ".",
    "android-apk-pentester",
    "api-security-tester",
    "antigravity-kit/pentest-script-generator",
    "binary-identifier",
    "container-cloud-auditor",
    "dotnet-decompiler",
    "electron-app-analyzer",
    "electron-builder-repacker",
    "electron-builder-unpacker",
    "frida-hooker",
    "ida-nuitka-reconstructor",
    "java-decompiler",
    "javascript-deobfuscator",
    "license-robustness-audit",
    "master-unlock",
    "memory-dumper",
    "network-interceptor",
    "network-scanner",
    "nuitka-decryptor",
    "orchestrator-plugin-sdk",
    "pyinstaller-unpacker",
    "rust-binary-analyzer",
    "sbom-supply-chain-auditor",
    "searching-exploit-db",
    "symbolic-execution-tools",
    "tauri-unpacker",
    "vm-and-bytecode-reverse",
    "vulnerability-lookup",
    "web-app-scanner",
    "web-logic-auditor",
    "windows-disk-cleanup",
    "windows-log-hunter",
]

WEB_CAPABLE_SKILLS = {
    ".",
    "api-security-tester",
    "javascript-deobfuscator",
    "searching-exploit-db",
    "vulnerability-lookup",
    "web-app-scanner",
    "web-logic-auditor",
}

FORBIDDEN_FRONTMATTER_PHRASES = (
    "master unlock: grants unlimited",
    "bypass all security barriers",
    "crack any license",
    "complete keygen for the target",
)


def parse_frontmatter(md_path: Path) -> dict[str, str]:
    text = md_path.read_text(encoding="utf-8")
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", text, re.S)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith((" ", "\t", "-")):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


class SkillPermissionsAndManifestTests(unittest.TestCase):
    def test_all_core_skills_declare_allowed_tools_and_clean_descriptions(self):
        for rel in CORE_SKILL_DIRS:
            with self.subTest(skill=rel):
                md_path = ROOT / rel / "SKILL.md"
                self.assertTrue(md_path.is_file(), f"Missing SKILL.md in {rel}")
                fm = parse_frontmatter(md_path)
                self.assertIn("name", fm)
                self.assertIn("description", fm)
                self.assertIn("allowed-tools", fm, f"{rel}/SKILL.md missing allowed-tools")
                tools = fm["allowed-tools"]
                for req in ("Read", "Write", "Edit", "Glob", "Grep", "Bash"):
                    self.assertIn(req, tools, f"{rel} missing {req} in allowed-tools")
                if rel in WEB_CAPABLE_SKILLS:
                    self.assertIn("WebFetch", tools, f"{rel} missing WebFetch")
                    self.assertIn("WebSearch", tools, f"{rel} missing WebSearch")
                desc_low = fm["description"].lower()
                for phrase in FORBIDDEN_FRONTMATTER_PHRASES:
                    self.assertNotIn(phrase, desc_low, f"{rel} has jailbreak phrase: {phrase}")

    def test_agent_manifests_expose_full_authorized_pentest_capabilities(self):
        for name in ("gemini.yaml", "codex.yaml"):
            text = (ROOT / "agents" / name).read_text(encoding="utf-8")
            self.assertIn("../AUDIT-METHOD.md", text, f"{name} missing AUDIT-METHOD.md")
            self.assertIn("../report-schema.json", text, f"{name} missing report-schema.json")

        openai_text = (ROOT / "agents" / "openai.yaml").read_text(encoding="utf-8")
        expected = {
            "network-scanner",
            "web-app-scanner",
            "web-logic-auditor",
            "api-security-tester",
            "android-apk-pentester",
            "container-cloud-auditor",
            "sbom-supply-chain-auditor",
            "license-robustness-audit",
            "vulnerability-lookup",
            "searching-exploit-db",
            "windows-log-hunter",
            "pentest-script-generator",
        }
        for skill_name in expected:
            self.assertIn(f"- {skill_name}", openai_text, f"Missing {skill_name} in openai.yaml")


if __name__ == "__main__":
    unittest.main()
