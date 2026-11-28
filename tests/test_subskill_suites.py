import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "output", "tests", "__pycache__", ".venv", "venv"}


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None):
    suite = unittest.TestSuite()
    suite.addTests(tests)
    glob_pat = pattern or "test*.py"
    for child in sorted(ROOT.iterdir()):
        if not child.is_dir() or child.name in SKIP_DIRS:
            continue
        sub_tests = child / "tests"
        if not sub_tests.is_dir():
            continue
        for test_file in sorted(sub_tests.glob(glob_pat)):
            if not test_file.is_file():
                continue
            safe_pkg = child.name.replace("-", "_")
            mod_name = f"_subskill_{safe_pkg}_{test_file.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, test_file)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = module
                spec.loader.exec_module(module)
                suite.addTests(loader.loadTestsFromModule(module))
    return suite
