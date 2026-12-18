"""Rendering tests for text and JSON output shapes."""

from __future__ import annotations

import json
import unittest

from iradiff.analyze import analyze_findings, diff_configs
from iradiff.model import Config
from iradiff.parser import parse_config_text
from iradiff.render import (
    check_to_dict,
    diff_to_dict,
    inventory_to_dict,
    plural,
    render_check,
    render_diff,
    render_inventory,
    render_stats,
    stats_to_dict,
)


def parse(text: str, path: str = "test.cfg") -> Config:
    return parse_config_text(text, path)


SAMPLE = (
    "! sample\n"
    "ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n"
    "ip prefix-list EDGE-IN seq 20 deny 10.99.0.0/16 ge 24 le 32\n"
    "ip access-list extended EDGE-IN\n"
    " remark web egress\n"
    " permit tcp any host 192.0.2.10 eq https log\n"
    " deny ip any any\n"
    "ip access-list standard MGMT\n"
    " permit host 10.0.0.5\n"
    "access-list 10 permit 10.0.0.0 0.255.255.255\n"
    "access-list 101 permit tcp any any eq 22\n"
    "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
    "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
    "ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1\n"
)


class PluralTests(unittest.TestCase):
    def test_singular_and_regular_plural(self):
        self.assertEqual(plural(0, "finding"), "0 findings")
        self.assertEqual(plural(1, "finding"), "1 finding")
        self.assertEqual(plural(2, "finding"), "2 findings")

    def test_explicit_plural_form(self):
        self.assertEqual(plural(1, "entry", "entries"), "1 entry")
        self.assertEqual(plural(2, "entry", "entries"), "2 entries")


class InventoryRenderTests(unittest.TestCase):
    def test_text_lists_sections_in_order(self):
        config = parse(SAMPLE, "sample.cfg")
        text = render_inventory(config)
        self.assertTrue(text.startswith("Config inventory: sample.cfg\nLines: 14\n\n"))
        self.assertIn("Prefix lists: 1\n- EDGE-IN (2 entries)\n", text)
        self.assertIn("  - seq 10 permit 10.0.0.0/8 le 24 (line 2)\n", text)
        self.assertIn("  - seq 20 deny 10.99.0.0/16 ge 24 le 32 (line 3)\n", text)
        self.assertIn("ACLs: 4\n", text)
        self.assertIn("- EDGE-IN (extended, 2 entries, line 4)\n", text)
        self.assertIn(
            "  - line 6: permit tcp src 0.0.0.0/0 dst 192.0.2.10/32 dport eq 443 log\n", text
        )
        self.assertIn("- 10 (standard, 1 entry, line 10)\n", text)
        self.assertIn("- 101 (extended, 1 entry, line 11)\n", text)
        self.assertIn("Static routes: 3\n", text)
        self.assertIn("- ip route 0.0.0.0/0 via 192.168.1.1 distance 1 (line 12)\n", text)
        self.assertIn(
            "- ip route 10.9.0.0/16 via 192.168.1.2 distance 10 name BACKUP (line 13)\n",
            text,
        )
        self.assertIn(
            "- ip route 192.168.50.0/24 dev GigabitEthernet0/1 distance 1 (line 14)\n",
            text,
        )
        self.assertTrue(text.endswith("\n"))

    def test_acl_and_prefix_sections_sorted_by_name(self):
        config = parse(
            "ip prefix-list Z permit 10.0.0.0/8\n"
            "ip prefix-list A permit 192.168.0.0/16\n"
            "ip access-list standard ZED\n permit any\n"
            "ip access-list standard ALPHA\n deny any\n"
        )
        text = render_inventory(config)
        self.assertLess(text.index("- A (1 entry)"), text.index("- Z (1 entry)"))
        self.assertLess(text.index("- ALPHA ("), text.index("- ZED ("))

    def test_routes_sorted_by_network_then_distance(self):
        config = parse(
            "ip route 10.0.0.0 255.0.0.0 192.168.1.1 20\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.2 10\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.3\n"
        )
        text = render_inventory(config)
        first = text.index("0.0.0.0/0")
        second = text.index("10.0.0.0/8 via 192.168.1.2 distance 10")
        third = text.index("10.0.0.0/8 via 192.168.1.1 distance 20")
        self.assertLess(first, second)
        self.assertLess(second, third)

    def test_empty_config_shows_none_sections(self):
        config = parse("")
        text = render_inventory(config)
        self.assertEqual(
            text,
            "Config inventory: test.cfg\nLines: 0\n\n"
            "Prefix lists: 0\n(none)\n\n"
            "ACLs: 0\n(none)\n\n"
            "Static routes: 0\n(none)\n",
        )

    def test_json_structure_and_keys(self):
        config = parse(SAMPLE, "sample.cfg")
        data = inventory_to_dict(config)
        self.assertEqual(
            list(data),
            [
                "tool",
                "version",
                "command",
                "config",
                "lines",
                "prefix_lists",
                "acls",
                "routes",
            ],
        )
        self.assertEqual(data["tool"], "iradiff")
        self.assertEqual(data["version"], "0.1.0")
        self.assertEqual(data["command"], "inventory")
        self.assertEqual(data["config"], "sample.cfg")
        self.assertEqual(data["lines"], 14)
        self.assertEqual(len(data["prefix_lists"]), 1)
        self.assertEqual(
            list(data["prefix_lists"][0]),
            ["name", "line", "entries"],
        )
        first_entry = data["prefix_lists"][0]["entries"][0]
        self.assertEqual(
            first_entry,
            {
                "seq": 10,
                "action": "permit",
                "prefix": "10.0.0.0/8",
                "ge": None,
                "le": 24,
                "line": 2,
            },
        )
        self.assertEqual(len(data["acls"]), 4)
        self.assertEqual([acl["name"] for acl in data["acls"]], ["10", "101", "EDGE-IN", "MGMT"])
        extended = data["acls"][2]
        self.assertEqual(
            extended["entries"][0]["destination_port"], {"operator": "eq", "values": [443]}
        )
        self.assertIsNone(extended["entries"][0]["source_port"])
        self.assertTrue(extended["entries"][0]["log"])
        self.assertEqual(
            extended["entries"][0]["text"],
            "permit tcp src 0.0.0.0/0 dst 192.0.2.10/32 dport eq 443 log",
        )
        self.assertEqual(len(data["routes"]), 3)
        self.assertEqual(
            list(data["routes"][1]),
            ["line", "prefix", "next_hop", "interface", "distance", "name"],
        )
        self.assertEqual(data["routes"][1]["prefix"], "10.9.0.0/16")
        self.assertEqual(data["routes"][2]["interface"], "GigabitEthernet0/1")
        self.assertIsNone(data["routes"][2]["next_hop"])
        json.dumps(data)

    def test_json_is_deterministic(self):
        config = parse(SAMPLE, "sample.cfg")
        self.assertEqual(inventory_to_dict(config), inventory_to_dict(parse(SAMPLE, "sample.cfg")))


class CheckRenderTests(unittest.TestCase):
    def test_clean_text(self):
        config = parse(SAMPLE, "sample.cfg")
        findings = analyze_findings(config)
        self.assertEqual(
            render_check(config, findings),
            "no findings (1 prefix list, 4 ACLs, 3 static routes)\n",
        )

    def test_clean_text_singular_counts(self):
        config = parse(
            "ip prefix-list P permit 10.0.0.0/8\n"
            "ip access-list standard A\n permit any\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        )
        self.assertEqual(
            render_check(config, []),
            "no findings (1 prefix list, 1 ACL, 1 static route)\n",
        )

    def test_finding_lines_and_summary(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8\n"
            "ip prefix-list P permit 10.0.0.0/33\n",
            "issues.cfg",
        )
        text = render_check(config, analyze_findings(config))
        self.assertEqual(
            text,
            "issues.cfg:2: warning prefix-list-duplicate: seq 20 duplicates seq 10 at line 1\n"
            "issues.cfg:3: error parse-error: prefix length 33 is outside 0..32\n"
            "2 findings: 1 error, 1 warning\n",
        )

    def test_json_shape(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8\n",
            "issues.cfg",
        )
        data = check_to_dict(config, analyze_findings(config))
        self.assertEqual(
            list(data),
            ["tool", "version", "command", "config", "findings", "summary"],
        )
        self.assertEqual(data["command"], "check")
        self.assertEqual(
            data["findings"],
            [
                {
                    "line": 2,
                    "severity": "warning",
                    "code": "prefix-list-duplicate",
                    "message": "seq 20 duplicates seq 10 at line 1",
                }
            ],
        )
        self.assertEqual(data["summary"], {"errors": 0, "warnings": 1, "total": 1})

    def test_clean_json_shape(self):
        config = parse("")
        data = check_to_dict(config, [])
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"errors": 0, "warnings": 0, "total": 0})


class DiffRenderTests(unittest.TestCase):
    def test_no_changes_text(self):
        config = parse(SAMPLE, "a.cfg")
        diff = diff_configs(config, parse(SAMPLE, "b.cfg"))
        self.assertEqual(
            render_diff(diff),
            "Config diff: a.cfg -> b.cfg\n\nno changes (1 prefix list, 4 ACLs, 3 static routes)\n",
        )

    def test_change_lines_signs_and_summary(self):
        old = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip access-list standard A\n permit any\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n",
            "old.cfg",
        )
        new = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 deny 10.1.0.0/16\n"
            "ip access-list standard A\n permit any\n"
            "ip access-list standard B\n permit host 10.0.0.5\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.2\n",
            "new.cfg",
        )
        text = render_diff(diff_configs(old, new))
        self.assertEqual(
            text,
            "Config diff: old.cfg -> new.cfg\n"
            "\n"
            "+ prefix-list P: seq 20 deny 10.1.0.0/16\n"
            "+ acl B (standard)\n"
            "+ acl B: permit ip src 10.0.0.5/32 dst 0.0.0.0/0\n"
            "- ip route 0.0.0.0/0 via 192.168.1.1 distance 1\n"
            "+ ip route 10.0.0.0/8 via 192.168.1.2 distance 1\n"
            "\n"
            "5 changes: 4 added, 1 removed\n",
        )

    def test_acl_removed_rendering(self):
        old = parse("ip access-list extended OLD\n permit tcp any any eq 22\n", "old.cfg")
        new = parse("", "new.cfg")
        text = render_diff(diff_configs(old, new))
        self.assertIn("- acl OLD (extended)\n", text)
        self.assertIn("- acl OLD: permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 22\n", text)
        self.assertIn("2 changes: 0 added, 2 removed\n", text)

    def test_singular_change_summary(self):
        old = parse("ip prefix-list P permit 10.0.0.0/8\n", "old.cfg")
        new = parse("", "new.cfg")
        text = render_diff(diff_configs(old, new))
        self.assertTrue(text.endswith("1 change: 0 added, 1 removed\n"))

    def test_json_shape(self):
        old = parse("ip prefix-list P permit 10.0.0.0/8\n", "old.cfg")
        new = parse("ip prefix-list P permit 10.1.0.0/16\n", "new.cfg")
        data = diff_to_dict(diff_configs(old, new))
        self.assertEqual(
            list(data),
            ["tool", "version", "command", "old", "new", "changes", "summary"],
        )
        self.assertEqual(data["command"], "diff")
        self.assertEqual((data["old"], data["new"]), ("old.cfg", "new.cfg"))
        self.assertEqual(
            data["changes"],
            [
                {
                    "kind": "prefix-list-entry-removed",
                    "list": "P",
                    "entry": "seq 5 permit 10.0.0.0/8",
                },
                {
                    "kind": "prefix-list-entry-added",
                    "list": "P",
                    "entry": "seq 5 permit 10.1.0.0/16",
                },
            ],
        )
        self.assertEqual(data["summary"], {"added": 1, "removed": 1, "total": 2})
        json.dumps(data)

    def test_no_changes_json(self):
        config = parse("ip route 0.0.0.0 0.0.0.0 192.168.1.1\n", "a.cfg")
        data = diff_to_dict(diff_configs(config, config))
        self.assertEqual(data["changes"], [])
        self.assertEqual(data["summary"], {"added": 0, "removed": 0, "total": 0})


class StatsRenderTests(unittest.TestCase):
    def test_text_counts(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8\n"
            "ip access-list standard A\n permit any\n"
            "ip access-list extended B\n deny ip any any\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.2\n",
            "s.cfg",
        )
        findings = analyze_findings(config)
        self.assertEqual(
            render_stats(config, findings),
            "Config stats: s.cfg\n"
            "Lines: 8\n"
            "Prefix lists: 1 (2 entries)\n"
            "ACLs: 2 (2 entries)\n"
            "Static routes: 2\n"
            "Findings: 1 (0 errors, 1 warning)\n",
        )

    def test_json_shape(self):
        config = parse(
            "ip prefix-list P permit 10.0.0.0/8\n"
            "ip access-list standard A\n permit any\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n",
            "s.cfg",
        )
        data = stats_to_dict(config, [])
        self.assertEqual(
            list(data),
            [
                "tool",
                "version",
                "command",
                "config",
                "lines",
                "prefix_lists",
                "prefix_list_entries",
                "acls",
                "acl_entries",
                "routes",
                "findings",
            ],
        )
        self.assertEqual(data["command"], "stats")
        self.assertEqual(data["prefix_lists"], 1)
        self.assertEqual(data["prefix_list_entries"], 1)
        self.assertEqual(data["acls"], 1)
        self.assertEqual(data["acl_entries"], 1)
        self.assertEqual(data["routes"], 1)
        self.assertEqual(data["findings"], {"errors": 0, "warnings": 0, "total": 0})
        json.dumps(data)

    def test_empty_config_stats(self):
        config = parse("")
        self.assertEqual(
            render_stats(config, []),
            "Config stats: test.cfg\nLines: 0\nPrefix lists: 0 (0 entries)\n"
            "ACLs: 0 (0 entries)\nStatic routes: 0\nFindings: 0 (0 errors, 0 warnings)\n",
        )


if __name__ == "__main__":
    unittest.main()
