"""CLI tests: subcommands, exit codes, JSON flag placement and error messages."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from iradiff import __version__
from tests.support import ROOT, TempDirTestCase, invoke_cli, run_cli

EXAMPLES = ROOT / "examples"
CLEAN = str(EXAMPLES / "clean.cfg")
ISSUES = str(EXAMPLES / "issues.cfg")
OLD = str(EXAMPLES / "old.cfg")
NEW = str(EXAMPLES / "new.cfg")


class CliBasicsTests(TempDirTestCase):
    def test_version_in_process(self):
        code, out, err = invoke_cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out, "iradiff 0.1.0\n")
        self.assertEqual(err, "")

    def test_version_subprocess_matches_package_version(self):
        self.assertEqual(__version__, "0.1.0")
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "iradiff {}\n".format(__version__))
        self.assertEqual(result.stderr, "")

    def test_no_command_exits_2(self):
        code, out, err = invoke_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("a command is required", err)
        self.assertIn("inventory, check, diff, stats", err)
        self.assertTrue(err.startswith("iradiff: "))

    def test_unknown_command_exits_2(self):
        code, out, err = invoke_cli("explain", CLEAN)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid choice", err)
        self.assertTrue(err.startswith("iradiff: "))

    def test_help_lists_commands_and_options(self):
        code, out, err = invoke_cli("--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for word in ("inventory", "check", "diff", "stats", "--json", "--version"):
            self.assertIn(word, out)

    def test_subcommand_help(self):
        for command in ("inventory", "check", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, "--help")
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertIn("CONFIG", out)
                self.assertIn("--json", out)
        code, out, err = invoke_cli("diff", "--help")
        self.assertEqual(code, 0)
        self.assertIn("OLD", out)
        self.assertIn("NEW", out)
        self.assertIn("--json", out)

    def test_missing_argument_exits_2(self):
        for command in ("inventory", "check", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("CONFIG", err)
        code, out, err = invoke_cli("diff", OLD)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("NEW", err)

    def test_extra_argument_exits_2(self):
        code, out, err = invoke_cli("check", CLEAN, "extra")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unrecognized arguments", err)

    def test_missing_file_exits_2(self):
        for command in ("inventory", "check", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, str(self.tmp / "missing.cfg"))
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("iradiff: cannot read "))
                self.assertIn("no such file", err)

    def test_directory_input_exits_2(self):
        code, out, err = invoke_cli("check", str(self.tmp))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("is a directory", err)

    def test_invalid_utf8_exits_2(self):
        path = self.write("bad.cfg", b"ip route \xff\xfe\n")
        code, out, err = invoke_cli("inventory", path)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "iradiff: {} is not valid UTF-8\n".format(path))


class InventoryCommandTests(TempDirTestCase):
    def test_clean_example_exit_0(self):
        result = run_cli("inventory", CLEAN)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertTrue(result.stdout.startswith("Config inventory: {}\n".format(CLEAN)))
        self.assertIn("Prefix lists: 1\n", result.stdout)
        self.assertIn("ACLs: 4\n", result.stdout)
        self.assertIn("Static routes: 3\n", result.stdout)

    def test_json_before_and_after_subcommand_match(self):
        before = invoke_cli("--json", "inventory", CLEAN)
        after = invoke_cli("inventory", "--json", CLEAN)
        self.assertEqual(before[0], 0)
        self.assertEqual(after[0], 0)
        self.assertEqual(before[1], after[1])
        self.assertEqual(before[2], "")
        data = json.loads(before[1])
        self.assertEqual(data["command"], "inventory")
        self.assertEqual(data["config"], CLEAN)

    def test_invalid_config_exits_2_with_first_error_location(self):
        path = self.write(
            "bad.cfg",
            "ip prefix-list P permit 10.0.0.0/8\nip prefix-list P permit 10.0.0.0/33\n",
        )
        code, out, err = invoke_cli("inventory", path)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "iradiff: {}:2: prefix length 33 is outside 0..32\n".format(path))

    def test_issues_example_is_rejected_by_inventory(self):
        code, out, err = invoke_cli("inventory", ISSUES)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("{}:14: non-contiguous wildcard mask".format(ISSUES), err)


class CheckCommandTests(TempDirTestCase):
    def test_clean_exit_0(self):
        result = run_cli("check", CLEAN)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "no findings (1 prefix list, 4 ACLs, 3 static routes)\n")
        self.assertEqual(result.stderr, "")

    def test_issues_exit_1_and_every_finding_code(self):
        result = run_cli("check", ISSUES)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], "9 findings: 3 errors, 6 warnings")
        self.assertEqual(len(lines), 10)
        for code in (
            "prefix-list-duplicate",
            "prefix-list-shadowed",
            "acl-duplicate",
            "acl-shadowed",
            "acl-empty",
            "route-duplicate",
            "parse-error",
        ):
            self.assertIn(code, result.stdout)
        self.assertIn("{}:3: warning prefix-list-duplicate:".format(ISSUES), result.stdout)
        self.assertIn("{}:11: warning acl-empty:".format(ISSUES), result.stdout)
        self.assertIn("{}:18: warning route-duplicate:".format(ISSUES), result.stdout)

    def test_check_accepts_parse_errors_as_findings(self):
        path = self.write("bad.cfg", "ip prefix-list P permit 10.0.0.0/33\n")
        code, out, err = invoke_cli("check", path)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "{}:1: error parse-error: prefix length 33 is outside 0..32\n"
            "1 finding: 1 error, 0 warnings\n".format(path),
        )

    def test_json_before_and_after_match(self):
        before = invoke_cli("--json", "check", ISSUES)
        after = invoke_cli("check", "--json", ISSUES)
        self.assertEqual(before[0], 1)
        self.assertEqual(before[1], after[1])
        self.assertEqual(before[2], "")
        data = json.loads(before[1])
        self.assertEqual(data["command"], "check")
        self.assertEqual(data["summary"], {"errors": 3, "warnings": 6, "total": 9})
        self.assertEqual(len(data["findings"]), 9)
        self.assertEqual(data["findings"][0]["line"], 3)
        self.assertEqual(data["findings"][0]["code"], "prefix-list-duplicate")

    def test_clean_json_exit_0(self):
        code, out, err = invoke_cli("--json", "check", CLEAN)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["total"], 0)


class DiffCommandTests(TempDirTestCase):
    def test_changes_exit_1(self):
        result = run_cli("diff", OLD, NEW)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertIn("10 changes: 6 added, 4 removed\n", result.stdout)
        self.assertIn("+ prefix-list EDGE-IN: seq 20 deny 10.98.0.0/16 le 32\n", result.stdout)
        self.assertIn("- acl LEGACY (standard)\n", result.stdout)
        self.assertIn("+ acl MGMT (standard)\n", result.stdout)
        self.assertIn(
            "- ip route 10.9.0.0/16 via 192.168.1.2 distance 10 name BACKUP\n", result.stdout
        )

    def test_no_changes_exit_0(self):
        code, out, err = invoke_cli("diff", CLEAN, CLEAN)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "Config diff: {} -> {}\n\nno changes (1 prefix list, 4 ACLs, 3 static routes)\n".format(
                CLEAN, CLEAN
            ),
        )

    def test_json_before_and_after_match(self):
        before = invoke_cli("--json", "diff", OLD, NEW)
        after = invoke_cli("diff", "--json", OLD, NEW)
        self.assertEqual(before[0], 1)
        self.assertEqual(before[1], after[1])
        data = json.loads(before[1])
        self.assertEqual(data["command"], "diff")
        self.assertEqual(data["summary"], {"added": 6, "removed": 4, "total": 10})
        self.assertEqual(len(data["changes"]), 10)

    def test_no_changes_json_exit_0(self):
        code, out, err = invoke_cli("diff", "--json", OLD, OLD)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["changes"], [])
        self.assertEqual(data["summary"]["total"], 0)

    def test_invalid_old_or_new_exits_2(self):
        path = self.write("bad.cfg", "ip route 10.0.0.0 255.0.0.0\n")
        code, out, err = invoke_cli("diff", path, CLEAN)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err,
            "iradiff: {}:1: expected an interface or next hop\n".format(path),
        )
        code, out, err = invoke_cli("diff", CLEAN, path)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("expected an interface or next hop", err)
        code, out, err = invoke_cli("diff", CLEAN, str(self.tmp / "missing.cfg"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("no such file", err)


class StatsCommandTests(TempDirTestCase):
    def test_old_example_text(self):
        code, out, err = invoke_cli("stats", OLD)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "Config stats: {}\n"
            "Lines: 11\n"
            "Prefix lists: 1 (2 entries)\n"
            "ACLs: 2 (3 entries)\n"
            "Static routes: 2\n"
            "Findings: 0 (0 errors, 0 warnings)\n".format(OLD),
        )

    def test_clean_example_text(self):
        code, out, err = invoke_cli("stats", CLEAN)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Prefix lists: 1 (2 entries)\n", out)
        self.assertIn("ACLs: 4 (5 entries)\n", out)
        self.assertIn("Static routes: 3\n", out)
        self.assertIn("Findings: 0 (0 errors, 0 warnings)\n", out)

    def test_json_before_and_after_match(self):
        before = invoke_cli("--json", "stats", OLD)
        after = invoke_cli("stats", "--json", OLD)
        self.assertEqual(before[0], 0)
        self.assertEqual(before[1], after[1])
        data = json.loads(before[1])
        self.assertEqual(data["command"], "stats")
        self.assertEqual(data["lines"], 11)
        self.assertEqual(data["prefix_list_entries"], 2)
        self.assertEqual(data["acl_entries"], 3)
        self.assertEqual(data["routes"], 2)
        self.assertEqual(data["findings"]["total"], 0)

    def test_invalid_config_exits_2(self):
        code, out, err = invoke_cli("stats", ISSUES)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("iradiff: {}:14: ".format(ISSUES)))


class ModuleInvocationTests(unittest.TestCase):
    def test_python_m_iradiff_runs_like_console_script(self):
        result = run_cli("check", CLEAN)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        proc = run_cli("--version")
        self.assertEqual(proc.stdout, "iradiff 0.1.0\n")

    def test_console_script_target_is_importable(self):
        from iradiff.cli import main

        self.assertTrue(callable(main))
        self.assertEqual(Path(ROOT / "iradiff" / "__main__.py").is_file(), True)


if __name__ == "__main__":
    unittest.main()
