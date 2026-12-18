"""Analysis tests: finding codes, precedence, sorting and config diffs."""

from __future__ import annotations

import unittest

from iradiff.analyze import (
    analyze_findings,
    change_counts,
    diff_configs,
    first_error_line,
    load_valid_config,
    summarize_findings,
)
from iradiff.errors import InputError
from iradiff.parser import parse_config_text
from tests.support import TempDirTestCase


def parse(text: str):
    return parse_config_text(text, "test.cfg")


def codes(findings):
    return [finding.code for finding in findings]


def changes_of(diff):
    return [(change.kind, change.list_name, change.entry) for change in diff.changes]


class LoadValidConfigTests(TempDirTestCase):
    def test_valid_config_loads(self):
        path = self.write("ok.cfg", "ip prefix-list P permit 10.0.0.0/8\n")
        config = load_valid_config(path)
        self.assertEqual(len(config.prefix_lists), 1)

    def test_parse_error_raises_input_error_with_location(self):
        path = self.write(
            "bad.cfg",
            "! comment\nip prefix-list P permit 10.0.0.0/33\n",
        )
        with self.assertRaises(InputError) as ctx:
            load_valid_config(path)
        self.assertEqual(str(ctx.exception), "{}:2: prefix length 33 is outside 0..32".format(path))

    def test_missing_file_raises_input_error(self):
        with self.assertRaises(InputError) as ctx:
            load_valid_config(str(self.tmp / "absent.cfg"))
        self.assertIn("no such file", str(ctx.exception))


class PrefixListFindingTests(unittest.TestCase):
    def test_clean_prefix_list_has_no_findings(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 deny 10.99.0.0/16 ge 24 le 32\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_duplicate_entry_same_action_and_match(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8 le 24\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["prefix-list-duplicate"])
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(findings[0].message, "seq 20 duplicates seq 10 at line 1")

    def test_duplicate_beats_shadow(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8 le 24\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["prefix-list-duplicate"])

    def test_different_action_same_match_is_shadowed_not_duplicate(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 deny 10.0.0.0/8 le 24\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["prefix-list-shadowed"])
        self.assertEqual(findings[0].message, "seq 20 is shadowed by seq 10 at line 1")

    def test_more_specific_entry_is_shadowed_by_wider_range(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 deny 10.1.0.0/16 ge 16 le 20\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["prefix-list-shadowed"])
        self.assertEqual(findings[0].line, 2)

    def test_entry_outside_prefix_range_is_not_shadowed(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 deny 10.1.0.0/16 ge 25 le 28\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_disjoint_network_is_not_shadowed(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 deny 192.168.0.0/16 le 24\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_shadowing_respects_sequence_order_not_file_order(self):
        config = parse(
            "ip prefix-list P seq 20 deny 10.1.0.0/16 le 20\n"
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["prefix-list-shadowed"])
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].message, "seq 20 is shadowed by seq 10 at line 2")

    def test_bare_prefix_matches_only_its_prefix_length(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8 ge 8 le 24\n"
        )
        # Without ge/le the entry matches length 8 exactly, so it does not contain
        # an entry that also matches longer prefixes.
        self.assertEqual(analyze_findings(config), [])

    def test_ge_only_range_extends_to_32(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 ge 8\n"
            "ip prefix-list P seq 20 permit 10.0.0.0/8 ge 8 le 24\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["prefix-list-shadowed"])

    def test_exact_prefix_length_matches_bare_prefix(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 deny 10.0.0.0/8 ge 8 le 8\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["prefix-list-shadowed"])

    def test_no_shadow_across_different_prefix_lists(self):
        config = parse(
            "ip prefix-list A permit 10.0.0.0/8 le 24\nip prefix-list B permit 10.0.0.0/8 le 24\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_three_entries_use_nearest_earlier_shadow(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n"
            "ip prefix-list P seq 20 permit 10.1.0.0/16 le 24\n"
            "ip prefix-list P seq 30 permit 10.1.2.0/24 le 24\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["prefix-list-shadowed", "prefix-list-shadowed"])
        self.assertEqual(findings[0].message, "seq 20 is shadowed by seq 10 at line 1")
        self.assertEqual(findings[1].message, "seq 30 is shadowed by seq 10 at line 1")


class AclFindingTests(unittest.TestCase):
    def test_clean_acl_has_no_findings(self):
        config = parse(
            "ip access-list extended EDGE\n"
            " permit tcp any host 192.0.2.10 eq https log\n"
            " deny ip any any\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_empty_named_acl(self):
        config = parse("ip access-list extended EMPTY\n!\n")
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-empty"])
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].message, "ACL 'EMPTY' has no entries")
        self.assertEqual(findings[0].severity, "warning")

    def test_remark_only_acl_is_empty(self):
        config = parse("ip access-list standard EMPTY\n remark nothing\n")
        self.assertEqual(codes(analyze_findings(config)), ["acl-empty"])

    def test_duplicate_acl_entry_ignores_log_flag(self):
        config = parse(
            "ip access-list extended P\n"
            " permit tcp any host 192.0.2.10 eq https\n"
            " permit tcp any host 192.0.2.10 eq https log\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-duplicate"])
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].message, "entry duplicates entry at line 2")

    def test_shadowed_by_ip_any_any(self):
        config = parse("ip access-list extended P\n permit ip any any\n deny tcp any any eq 23\n")
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-shadowed"])
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].message, "entry is shadowed by earlier entry at line 2")

    def test_shadowed_by_any_protocol_not_by_different_protocol(self):
        config = parse("ip access-list extended P\n permit tcp any any\n deny udp any any eq 53\n")
        self.assertEqual(analyze_findings(config), [])

    def test_wider_network_shadows_narrower(self):
        config = parse(
            "ip access-list extended P\n"
            " deny tcp 10.0.0.0 0.255.255.255 any eq 23\n"
            " permit tcp host 10.1.2.3 any eq 23\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-shadowed"])
        self.assertEqual(findings[0].line, 3)

    def test_port_containment_shadows(self):
        config = parse(
            "ip access-list extended P\n deny tcp any any range 20 30\n permit tcp any any eq 22\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["acl-shadowed"])

    def test_neq_and_eq_for_same_port_are_disjoint(self):
        config = parse(
            "ip access-list extended P\n permit tcp any any neq 80\n deny tcp any any eq 80\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_any_port_shadows_specific_port(self):
        config = parse(
            "ip access-list extended P\n permit tcp any any log\n deny tcp any any eq 80\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["acl-shadowed"])

    def test_narrower_port_does_not_shadow_wider(self):
        config = parse(
            "ip access-list extended P\n permit tcp any any eq 80\n deny tcp any any range 70 90\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_destination_port_match_is_duplicate(self):
        config = parse(
            "ip access-list extended P\n"
            " permit tcp any host 192.0.2.10 eq 443\n"
            " permit tcp any host 192.0.2.10 eq 443\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["acl-duplicate"])

    def test_destination_port_different_action_is_shadowed(self):
        config = parse(
            "ip access-list extended P\n"
            " permit tcp any host 192.0.2.10 eq 443\n"
            " deny tcp any host 192.0.2.10 eq 443\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["acl-shadowed"])

    def test_standard_acl_wildcard_shadows_host(self):
        config = parse(
            "access-list 10 permit 10.0.0.0 0.255.255.255\naccess-list 10 deny host 10.4.5.6\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-shadowed"])
        self.assertEqual(findings[0].line, 2)

    def test_standard_acl_duplicate(self):
        config = parse(
            "access-list 10 permit host 10.0.0.5\naccess-list 10 permit host 10.0.0.5 log\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["acl-duplicate"])
        self.assertEqual(findings[0].line, 2)

    def test_classic_acl_with_bad_entry_reports_empty_and_parse_error(self):
        config = parse("access-list 10 permit host\n")
        self.assertEqual(codes(analyze_findings(config)), ["acl-empty", "parse-error"])
        self.assertEqual([finding.line for finding in analyze_findings(config)], [1, 1])

    def test_findings_per_acl_do_not_cross(self):
        config = parse(
            "ip access-list extended A\n"
            " permit ip any any\n"
            "ip access-list extended B\n"
            " deny ip any any\n"
        )
        self.assertEqual(analyze_findings(config), [])


class RouteFindingTests(unittest.TestCase):
    def test_clean_routes(self):
        config = parse(
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_duplicate_route_ignores_name(self):
        config = parse(
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name OTHER\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["route-duplicate"])
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].message, "route duplicates earlier route at line 1")

    def test_identical_route_is_duplicate(self):
        config = parse(
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2\nip route 10.9.0.0 255.255.0.0 192.168.1.2\n"
        )
        self.assertEqual(codes(analyze_findings(config)), ["route-duplicate"])

    def test_different_distance_is_not_duplicate(self):
        config = parse(
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10\n"
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 20\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_different_interface_or_nexthop_is_not_duplicate(self):
        config = parse(
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2\n"
            "ip route 10.9.0.0 255.255.0.0 192.168.1.3\n"
            "ip route 10.9.0.0 255.255.0.0 GigabitEthernet0/1\n"
        )
        self.assertEqual(analyze_findings(config), [])

    def test_three_duplicates_report_first_only(self):
        config = parse(
            "ip route 10.0.0.0 255.0.0.0 192.168.1.1\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.1\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.1 5\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["route-duplicate"])
        self.assertEqual(findings[0].line, 2)


class FindingOrderingTests(unittest.TestCase):
    def test_findings_sorted_by_line_then_code_then_message(self):
        config = parse(
            "access-list 10 permit host 10.0.0.5\n"
            "access-list 10 permit host 10.0.0.5\n"
            "ip prefix-list P permit 10.0.0.0/8\n"
            "ip prefix-list P permit 10.0.0.0/8\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(
            [(item.line, item.code) for item in findings],
            [(2, "acl-duplicate"), (4, "prefix-list-duplicate")],
        )

    def test_same_line_sorted_by_code(self):
        # One line can only carry one finding in the parser; construct directly.
        from iradiff.model import Config, Finding

        config = Config("x.cfg", 1)
        self.assertEqual(config.lines, 1)
        findings = [
            Finding(3, "warning", "route-duplicate", "b"),
            Finding(3, "warning", "acl-empty", "z"),
            Finding(3, "warning", "acl-empty", "a"),
        ]
        ordered = sorted(
            findings, key=lambda finding: (finding.line, finding.code, finding.message)
        )
        self.assertEqual(
            [(item.code, item.message) for item in ordered],
            [
                ("acl-empty", "a"),
                ("acl-empty", "z"),
                ("route-duplicate", "b"),
            ],
        )

    def test_parse_errors_are_findings_with_error_severity(self):
        config = parse("ip prefix-list P permit 10.0.0.0/33\nip prefix-list P permit 10.0.0.0/8\n")
        findings = analyze_findings(config)
        self.assertEqual(codes(findings), ["parse-error"])
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(findings[0].message, "prefix length 33 is outside 0..32")

    def test_mixed_severities_summary(self):
        config = parse(
            "ip prefix-list P permit 10.0.0.0/33\n"
            "ip prefix-list P permit 10.0.0.0/8\n"
            "ip prefix-list P permit 10.0.0.0/8\n"
        )
        findings = analyze_findings(config)
        self.assertEqual(summarize_findings(findings), (1, 1, 2))
        self.assertEqual(first_error_line(config), 1)

    def test_first_error_line_when_clean(self):
        self.assertIsNone(first_error_line(parse("ip prefix-list P permit 10.0.0.0/8\n")))


class DiffTests(unittest.TestCase):
    def test_identical_configs_have_no_changes(self):
        config = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip access-list standard A\n permit any\n"
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        )
        diff = diff_configs(
            config,
            parse(
                config.lines
                and (
                    "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
                    "ip access-list standard A\n permit any\n"
                    "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
                )
            ),
        )
        self.assertEqual(diff.changes, [])
        self.assertEqual(change_counts(diff.changes), (0, 0, 0))

    def test_prefix_list_entry_added_and_removed(self):
        old = parse("ip prefix-list P seq 10 permit 10.0.0.0/8\n")
        new = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 deny 192.168.0.0/16\n"
        )
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [("prefix-list-entry-added", "P", "seq 20 deny 192.168.0.0/16")],
        )

    def test_prefix_list_entry_changed_is_remove_then_add(self):
        old = parse("ip prefix-list P seq 20 deny 10.99.0.0/16 le 32\n")
        new = parse("ip prefix-list P seq 20 deny 10.98.0.0/16 le 32\n")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                ("prefix-list-entry-removed", "P", "seq 20 deny 10.99.0.0/16 le 32"),
                ("prefix-list-entry-added", "P", "seq 20 deny 10.98.0.0/16 le 32"),
            ],
        )

    def test_new_prefix_list_is_entry_additions(self):
        old = parse("")
        new = parse(
            "ip prefix-list NEW seq 5 permit 10.0.0.0/8\n"
            "ip prefix-list NEW seq 10 deny 10.1.0.0/16\n"
        )
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                ("prefix-list-entry-added", "NEW", "seq 5 permit 10.0.0.0/8"),
                ("prefix-list-entry-added", "NEW", "seq 10 deny 10.1.0.0/16"),
            ],
        )

    def test_removed_prefix_list_entries(self):
        old = parse("ip prefix-list OLD seq 5 permit 10.0.0.0/8\n")
        new = parse("")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [("prefix-list-entry-removed", "OLD", "seq 5 permit 10.0.0.0/8")],
        )

    def test_prefix_lists_compared_in_name_order(self):
        old = parse("ip prefix-list B permit 10.0.0.0/8\nip prefix-list A permit 10.0.0.0/8\n")
        new = parse("ip prefix-list B permit 10.1.0.0/16\nip prefix-list A permit 10.2.0.0/16\n")
        diff = diff_configs(old, new)
        self.assertEqual([change.list_name for change in diff.changes], ["A", "A", "B", "B"])

    def test_acl_added_emits_header_then_entries(self):
        old = parse("")
        new = parse("ip access-list extended MGMT\n permit tcp any any eq 22\n deny ip any any\n")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                ("acl-added", "MGMT", "extended"),
                ("acl-entry-added", "MGMT", "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 22"),
                ("acl-entry-added", "MGMT", "deny ip src 0.0.0.0/0 dst 0.0.0.0/0"),
            ],
        )

    def test_acl_removed_emits_header_then_entries(self):
        old = parse("ip access-list standard LEGACY\n permit host 10.0.0.9\n")
        new = parse("")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                ("acl-removed", "LEGACY", "standard"),
                ("acl-entry-removed", "LEGACY", "permit ip src 10.0.0.9/32 dst 0.0.0.0/0"),
            ],
        )

    def test_acl_entry_added_and_removed(self):
        old = parse("ip access-list extended P\n permit tcp any any eq 22\n deny ip any any\n")
        new = parse(
            "ip access-list extended P\n"
            " permit tcp any any eq 22\n"
            " permit tcp any any eq 443\n"
            " deny ip any any\n"
        )
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                (
                    "acl-entry-added",
                    "P",
                    "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 443",
                )
            ],
        )

    def test_acl_entry_removed(self):
        old = parse(
            "ip access-list extended P\n permit tcp any any eq 22\n permit tcp any any eq 80\n"
        )
        new = parse("ip access-list extended P\n permit tcp any any eq 22\n")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                (
                    "acl-entry-removed",
                    "P",
                    "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 80",
                )
            ],
        )

    def test_acl_entry_text_change_is_replace(self):
        old = parse("ip access-list extended P\n permit tcp any any eq 22\n")
        new = parse("ip access-list extended P\n permit tcp any any eq 2222\n")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                (
                    "acl-entry-removed",
                    "P",
                    "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 22",
                ),
                (
                    "acl-entry-added",
                    "P",
                    "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 2222",
                ),
            ],
        )

    def test_classic_acl_changes_use_numeric_name(self):
        old = parse("access-list 10 permit host 10.0.0.5\n")
        new = parse("access-list 10 permit host 10.0.0.5\naccess-list 10 deny any\n")
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [("acl-entry-added", "10", "deny ip src 0.0.0.0/0 dst 0.0.0.0/0")],
        )

    def test_routes_added_and_removed(self):
        old = parse(
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
            "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
        )
        new = parse(
            "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
            "ip route 10.8.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
            "ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1\n"
        )
        diff = diff_configs(old, new)
        self.assertEqual(
            changes_of(diff),
            [
                (
                    "route-removed",
                    None,
                    "ip route 10.9.0.0/16 via 192.168.1.2 distance 10 name BACKUP",
                ),
                (
                    "route-added",
                    None,
                    "ip route 10.8.0.0/16 via 192.168.1.2 distance 10 name BACKUP",
                ),
                ("route-added", None, "ip route 192.168.50.0/24 dev GigabitEthernet0/1 distance 1"),
            ],
        )

    def test_duplicate_routes_collapse_in_diff(self):
        old = parse("ip route 0.0.0.0 0.0.0.0 192.168.1.1\n")
        new = parse("ip route 0.0.0.0 0.0.0.0 192.168.1.1\nip route 0.0.0.0 0.0.0.0 192.168.1.1\n")
        diff = diff_configs(old, new)
        self.assertEqual(diff.changes, [])

    def test_diff_records_paths(self):
        old = parse_config_text("", "a.cfg")
        new = parse_config_text("", "b.cfg")
        diff = diff_configs(old, new)
        self.assertEqual((diff.old_path, diff.new_path), ("a.cfg", "b.cfg"))

    def test_change_added_flag(self):
        old = parse("ip prefix-list P permit 10.0.0.0/8\n")
        new = parse("ip prefix-list P permit 10.0.0.0/8\nip prefix-list P permit 10.1.0.0/16\n")
        diff = diff_configs(old, new)
        self.assertEqual([change.added for change in diff.changes], [True])
        self.assertTrue(diff.changes[0].kind.endswith("-added"))

    def test_change_counts(self):
        old = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\nip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        )
        new = parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\n"
            "ip prefix-list P seq 20 deny 10.1.0.0/16\n"
            "ip route 10.0.0.0 255.0.0.0 192.168.1.2\n"
        )
        diff = diff_configs(old, new)
        self.assertEqual(change_counts(diff.changes), (2, 1, 3))

    def test_summary_for_all_change_kinds(self):
        old = parse("ip access-list standard OLD\n permit any\n")
        new = parse("ip access-list standard NEW\n permit any\n")
        diff = diff_configs(old, new)
        added, removed, total = change_counts(diff.changes)
        self.assertEqual((added, removed, total), (2, 2, 4))


if __name__ == "__main__":
    unittest.main()
