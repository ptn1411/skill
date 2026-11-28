import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "disk_cleanup_tool.py"


def load_tool():
    spec = importlib.util.spec_from_file_location("disk_cleanup_tool", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DiskCleanupToolTests(unittest.TestCase):
    def test_format_size_uses_mb_and_gb(self):
        tool = load_tool()

        self.assertEqual(tool.format_size(512 * 1024**2), "512.00 MB")
        self.assertEqual(tool.format_size(2 * 1024**3), "2.00 GB")

    def test_project_cache_scan_detects_removable_build_artifacts(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_file(root / "web" / "node_modules" / "pkg" / "index.js", "x")
            self.write_file(root / "rust" / "Cargo.toml", "[package]\n")
            self.write_file(root / "rust" / "target" / "debug" / "app.exe", "x")
            self.write_file(root / "python" / ".venv" / "pyvenv.cfg", "home = test\n")
            self.write_file(root / "not-rust" / "target" / "keep.bin", "x")

            entries = tool.scan_project_caches([root], min_bytes=0)
            found = {(entry["category"], Path(entry["path"]).name) for entry in entries}

            self.assertIn(("Node.js node_modules", "node_modules"), found)
            self.assertIn(("Rust target cache", "target"), found)
            self.assertIn(("Python environment/cache", ".venv"), found)
            self.assertNotIn(("Rust target cache", "not-rust"), found)

    def test_project_cache_scan_detects_many_language_build_outputs(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_file(root / "java-gradle" / "build.gradle", "plugins {}\n")
            self.write_file(root / "java-gradle" / "build" / "classes" / "Main.class", "x")
            self.write_file(root / "java-maven" / "pom.xml", "<project />\n")
            self.write_file(root / "java-maven" / "target" / "app.jar", "x")
            self.write_file(root / "dotnet" / "App.csproj", "<Project />\n")
            self.write_file(root / "dotnet" / "bin" / "Debug" / "App.dll", "x")
            self.write_file(root / "dotnet" / "obj" / "project.assets.json", "x")
            self.write_file(root / "php" / "composer.json", "{}\n")
            self.write_file(root / "php" / "vendor" / "autoload.php", "x")
            self.write_file(root / "dart" / "pubspec.yaml", "name: app\n")
            self.write_file(root / "dart" / ".dart_tool" / "package_config.json", "x")
            self.write_file(root / "elixir" / "mix.exs", "defmodule App.MixProject do end\n")
            self.write_file(root / "elixir" / "_build" / "dev" / "app.beam", "x")
            self.write_file(root / "ruby" / "Gemfile", "source 'https://rubygems.org'\n")
            self.write_file(root / "ruby" / "vendor" / "bundle" / "ruby" / "cache.bin", "x")
            self.write_file(root / "cpp" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.20)\n")
            self.write_file(root / "cpp" / "cmake-build-debug" / "app.exe", "x")

            entries = tool.scan_project_caches([root], min_bytes=0)
            found = {(entry["category"], Path(entry["path"]).name) for entry in entries}

            self.assertIn(("Java/Gradle build output", "build"), found)
            self.assertIn(("Java/Maven target output", "target"), found)
            self.assertIn((".NET build output", "bin"), found)
            self.assertIn((".NET build output", "obj"), found)
            self.assertIn(("PHP Composer vendor", "vendor"), found)
            self.assertIn(("Dart/Flutter tool cache", ".dart_tool"), found)
            self.assertIn(("Elixir build output", "_build"), found)
            self.assertIn(("Ruby bundled gems", "bundle"), found)
            self.assertIn(("C/C++ CMake build output", "cmake-build-debug"), found)

    def test_clean_project_caches_is_dry_run_by_default(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "web" / "node_modules"
            self.write_file(target / "pkg" / "index.js", "x")
            entries = tool.scan_project_caches([root], min_bytes=0)

            result = tool.clean_project_caches(entries, execute=False)

            self.assertTrue(target.exists())
            self.assertEqual(result[0]["status"], "dry-run")

    def test_clean_project_caches_deletes_only_when_execute_true(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "rust" / "target"
            self.write_file(root / "rust" / "Cargo.toml", "[package]\n")
            self.write_file(target / "debug" / "app.exe", "x")
            entries = tool.scan_project_caches([root], min_bytes=0)

            result = tool.clean_project_caches(entries, execute=True)

            self.assertFalse(target.exists())
            self.assertEqual(result[0]["status"], "deleted")

    def test_clean_project_caches_deletes_only_selected_paths(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            selected = root / "web-a" / "node_modules"
            unselected = root / "web-b" / "node_modules"
            self.write_file(selected / "pkg" / "index.js", "x")
            self.write_file(unselected / "pkg" / "index.js", "x")
            entries = tool.scan_project_caches([root], min_bytes=0)

            result = tool.clean_project_caches(entries, execute=True, selected_paths=[selected])
            statuses = {Path(item["path"]).parent.name: item["status"] for item in result}

            self.assertFalse(selected.exists())
            self.assertTrue(unselected.exists())
            self.assertEqual(statuses["web-a"], "deleted")
            self.assertEqual(statuses["web-b"], "not-selected")

    def test_cli_refuses_yes_cleanup_without_selected_delete_paths(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "web" / "node_modules"
            self.write_file(target / "pkg" / "index.js", "x")

            code = tool.main(
                [
                    "--mode",
                    "project-caches",
                    "--project-root",
                    str(root),
                    "--min-mb",
                    "0",
                    "--clean-project-caches",
                    "--yes",
                ]
            )

            self.assertEqual(code, 2)
            self.assertTrue(target.exists())

    @staticmethod
    def write_file(path: Path, content: str):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
