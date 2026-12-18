"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from iradiff import __version__
from tests.support import ROOT, run_tool

EXAMPLES = ROOT / "examples"
EXPECTED_UNIT_TESTS = 284
EXAMPLE_FILES = ["clean.cfg", "issues.cfg", "new.cfg", "old.cfg"]

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def normalized(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def example_bytes(directory: Path) -> Dict[str, bytes]:
    return {name: (directory / name).read_bytes() for name in EXAMPLE_FILES}


class DemoGeneratorTests(unittest.TestCase):
    def test_make_demo_check_passes(self):
        proc = run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "examples/ is up to date (4 files)\n")
        self.assertEqual(proc.stderr, "")

    def test_example_directory_shape(self):
        names = sorted(
            path.relative_to(EXAMPLES).as_posix() for path in EXAMPLES.rglob("*") if path.is_file()
        )
        self.assertEqual(names, EXAMPLE_FILES)
        directories = [path for path in EXAMPLES.rglob("*") if path.is_dir()]
        self.assertEqual(directories, [])

    def test_example_contents(self):
        clean = (EXAMPLES / "clean.cfg").read_text(encoding="utf-8")
        issues = (EXAMPLES / "issues.cfg").read_text(encoding="utf-8")
        old = (EXAMPLES / "old.cfg").read_text(encoding="utf-8")
        new = (EXAMPLES / "new.cfg").read_text(encoding="utf-8")
        self.assertIn("ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24", clean)
        self.assertIn("access-list 10 permit 10.0.0.0 0.255.255.255", clean)
        self.assertIn("ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1", clean)
        self.assertNotIn("ip prefix-list BAD", clean)
        self.assertIn("ip prefix-list BAD seq 10 permit 10.0.0.0/33", issues)
        self.assertIn("access-list 10 permit 10.0.0.1 255.255.255.0", issues)
        self.assertIn("ip route 10.77.0.0 255.255.0.0", issues)
        self.assertNotEqual(old, new)
        self.assertIn("ip access-list standard LEGACY", old)
        self.assertIn("ip access-list standard MGMT", new)

    def test_generator_writes_and_checks_temporary_directory(self):
        with tempfile.TemporaryDirectory(prefix="iradiff-demo-test-") as tmp:
            out = Path(tmp) / "examples"
            proc = run_tool("tools/make_demo.py", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout, "wrote 4 files to {}\n".format(out))
            self.assertEqual(proc.stderr, "")
            self.assertEqual(example_bytes(out), example_bytes(EXAMPLES))
            check = run_tool("tools/make_demo.py", "--out", str(out), "--check")
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            self.assertEqual(check.stdout, "examples/ is up to date (4 files)\n")

    def test_generator_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="iradiff-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="iradiff-demo-b-") as second:
                for directory in (first, second):
                    proc = run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                self.assertEqual(example_bytes(Path(first)), example_bytes(Path(second)))

    def test_check_detects_missing_changed_or_extra_files(self):
        for case in ("missing_file", "changed_file", "extra_file", "empty_directory"):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="iradiff-demo-stale-") as tmp:
                    copy = Path(tmp) / "examples"
                    if case != "empty_directory":
                        copy.mkdir()
                        for name in EXAMPLE_FILES:
                            shutil.copy2(str(EXAMPLES / name), str(copy / name))
                    if case == "missing_file":
                        (copy / "issues.cfg").unlink()
                        wanted = "issues.cfg"
                    elif case == "changed_file":
                        path = copy / "old.cfg"
                        path.write_text(
                            path.read_text(encoding="utf-8") + "! extra\n", encoding="utf-8"
                        )
                        wanted = "old.cfg"
                    elif case == "extra_file":
                        (copy / "extra.cfg").write_text("! x\n", encoding="utf-8")
                        wanted = "extra.cfg"
                    else:
                        wanted = None
                    proc = run_tool("tools/make_demo.py", "--out", str(copy), "--check")
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
                    if wanted is None:
                        self.assertIn("clean.cfg", proc.stdout)
                    else:
                        self.assertIn(wanted, proc.stdout)

    def test_check_missing_directory_or_regular_file(self):
        with tempfile.TemporaryDirectory(prefix="iradiff-demo-missing-") as tmp:
            missing = Path(tmp) / "examples-not-here"
            proc = run_tool("tools/make_demo.py", "--out", str(missing), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
            regular = Path(tmp) / "file"
            regular.write_text("x", encoding="utf-8")
            proc = run_tool("tools/make_demo.py", "--out", str(regular), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))


class DocumentationTests(unittest.TestCase):
    def readme(self) -> str:
        return (ROOT / "README.md").read_text(encoding="utf-8")

    def test_check_readme_script_matches_current_output(self):
        proc = run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "7 of 7 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_sections_and_behavior(self):
        text = normalized(self.readme())
        for phrase in (
            "# iradiff",
            "## Purpose",
            "## Problem",
            "## Features",
            "## How it works",
            "## Requirements",
            "## Installation",
            "## Quick start",
            "## CLI reference",
            "## Finding codes",
            "## JSON output",
            "## Supported syntax",
            "## Security notes",
            "## Limitations",
            "## Development",
            "## License",
            "iradiff check examples/clean.cfg",
            "iradiff inventory examples/clean.cfg",
            "iradiff check examples/issues.cfg",
            "iradiff stats examples/old.cfg",
            "iradiff diff examples/old.cfg examples/new.cfg",
            "iradiff diff examples/clean.cfg examples/clean.cfg",
            "--json",
            "--version",
            "Python 3.9",
            "No third-party packages",
            "MIT",
            "0.1.0",
            "Deterministic",
            "Seven finding codes",
            "prefix-list-duplicate",
            "prefix-list-shadowed",
            "acl-duplicate",
            "acl-shadowed",
            "acl-empty",
            "route-duplicate",
            "parse-error",
            "Exit codes",
            "Read-only and offline",
            "The checked-in test suite has {} tests.".format(EXPECTED_UNIT_TESTS),
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@@" + "media", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = self.readme()
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 7)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ iradiff check examples/clean.cfg",
                "$ iradiff inventory examples/clean.cfg",
                "$ iradiff check examples/issues.cfg",
                "$ iradiff stats examples/old.cfg",
                "$ iradiff diff examples/old.cfg examples/new.cfg",
                "$ iradiff diff examples/clean.cfg examples/clean.cfg",
                "$ iradiff --version",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = self.readme()
        parts = text.split("```json\n")
        blocks = [part.split("```")[0] for part in parts[1:]]
        self.assertEqual(len(blocks), 1)
        documented = json.loads(blocks[0])
        proc = run_tool("-m", "iradiff", "--json", "check", "examples/clean.cfg")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(
            list(documented),
            ["tool", "version", "command", "config", "findings", "summary"],
        )
        self.assertEqual(documented["tool"], "iradiff")
        self.assertEqual(documented["command"], "check")
        self.assertEqual(documented["config"], "examples/clean.cfg")
        self.assertEqual(documented["findings"], [])

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(
            text.startswith("# Changelog\n\n## 0.1.0 — 2026-12-18\n\nInitial release.\n")
        )
        flat = normalized(text)
        for phrase in (
            "`iradiff inventory CONFIG`",
            "`iradiff check CONFIG`",
            "`iradiff diff OLD NEW`",
            "`iradiff stats CONFIG`",
            "7 finding codes",
            "`--json`",
            "Exit codes: 0 clean, completed or no changes, 1 findings reported by `check` or changes reported by `diff`, 2 usage, I/O or parse errors for commands that require a valid config",
            "matrix for Python 3.9, 3.11, 3.13 and 3.14",
            "Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
            "Read-only and offline",
        ):
            self.assertIn(phrase, flat, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Read-only and offline: reads config text only, writes nothing, starts no subprocesses and opens no sockets.",
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "iradiff --version",
            "iradiff inventory examples/clean.cfg > /dev/null",
            "iradiff --json inventory examples/clean.cfg > /dev/null",
            "iradiff inventory --json examples/clean.cfg > /dev/null",
            "iradiff check examples/clean.cfg > /dev/null",
            "iradiff --json check examples/clean.cfg > /dev/null",
            "iradiff stats examples/clean.cfg > /dev/null",
            "iradiff --json stats examples/old.cfg > /dev/null",
            "iradiff diff examples/clean.cfg examples/clean.cfg > /dev/null",
            "iradiff check examples/issues.cfg > /dev/null 2>&1",
            "iradiff --json check examples/issues.cfg > /dev/null 2>&1",
            "iradiff diff examples/old.cfg examples/new.cfg > /dev/null 2>&1",
            "iradiff --json diff examples/old.cfg examples/new.cfg > /dev/null 2>&1",
            "iradiff inventory examples/issues.cfg > /dev/null 2>&1",
            "iradiff check examples/missing.cfg > /dev/null 2>&1",
            "iradiff diff examples/clean.cfg examples/issues.cfg > /dev/null 2>&1",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("pip install pytest", text)

    def test_publish_script_metadata(self):
        path = ROOT / "publish.sh"
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/iradiff"',
            "v0.1.0",
            "Offline differ and linter for Cisco-style prefix-lists, ACLs and static routes: flags shadowed or duplicate entries and summarizes config changes.",
            '"network","cisco","acl","prefix-list","routing","diff","security","cli"',
            "8 topics",
            "repository exists",
            "already exists",
            "set -euo pipefail",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("git push --force", text)
        self.assertEqual(text.count('"names":'), 1)
        self.assertTrue(path.stat().st_mode & 0o111)
        proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('iradiff = "iradiff.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "include iradiff/py.typed",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)
        for name in EXAMPLE_FILES:
            self.assertIn("include examples/" + name, manifest, name)
        self.assertNotIn("recursive-include examples", manifest)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "iradiff"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/iradiff",
            "Offline differ and linter for Cisco-style prefix-lists",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["iradiff"]',
            'iradiff = ["py.typed"]',
            'packages = ["iradiff"]',
            '"network"',
            '"cisco"',
            '"acl"',
            '"prefix-list"',
            '"routing"',
            '"diff"',
            '"cli"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies =", pyproject)
        self.assertNotIn("[project.optional-dependencies]", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "dataclasses",
            "difflib",
            "iradiff",
            "ipaddress",
            "json",
            "pathlib",
            "sys",
            "typing",
        }
        for path in sorted((ROOT / "iradiff").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_package_module_list(self):
        names = sorted(path.name for path in (ROOT / "iradiff").glob("*.py"))
        self.assertEqual(
            names,
            [
                "__init__.py",
                "__main__.py",
                "analyze.py",
                "cli.py",
                "errors.py",
                "model.py",
                "parser.py",
                "render.py",
            ],
        )

    def test_tools_and_scripts_import_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "pathlib",
            "subprocess",
            "sys",
            "typing",
        }
        for directory in ("tools", "scripts"):
            for path in sorted((ROOT / directory).glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_tests_import_only_stdlib_or_package(self):
        allowed = {
            "__future__",
            "ast",
            "contextlib",
            "io",
            "ipaddress",
            "iradiff",
            "json",
            "pathlib",
            "re",
            "shutil",
            "subprocess",
            "sys",
            "tempfile",
            "tests",
            "typing",
            "unittest",
        }
        for path in sorted((ROOT / "tests").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_version_is_consistent(self):
        self.assertEqual(__version__, "0.1.0")
        init = (ROOT / "iradiff" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init)
        self.assertTrue((ROOT / "iradiff" / "py.typed").is_file())
        self.assertEqual((ROOT / "iradiff" / "py.typed").read_bytes(), b"")
        self.assertEqual((ROOT / "LICENSE").read_text(encoding="utf-8"), MIT_TEXT)


if __name__ == "__main__":
    unittest.main()
