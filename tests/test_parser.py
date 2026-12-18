"""Parser tests: addresses, ports, prefix-lists, ACLs, routes and config files."""

from __future__ import annotations

import unittest
from ipaddress import IPv4Network

from iradiff.errors import InputError
from iradiff.model import PortSpec
from iradiff.parser import parse_acl_entry, parse_address, parse_config, parse_port
from tests.support import TempDirTestCase


class ParseMixin:
    def parse(self, text: str, path: str = "test.cfg"):
        from iradiff.parser import parse_config_text

        return parse_config_text(text, path)


class AddressTests(unittest.TestCase):
    def test_any_address(self):
        network, index = parse_address(["any"], 0)
        self.assertEqual(network, IPv4Network("0.0.0.0/0"))
        self.assertEqual(index, 1)

    def test_host_address(self):
        network, index = parse_address(["host", "192.0.2.7"], 0)
        self.assertEqual(network, IPv4Network("192.0.2.7/32"))
        self.assertEqual(index, 2)

    def test_wildcard_address(self):
        network, index = parse_address(["10.1.2.3", "0.0.0.255"], 0)
        self.assertEqual(network, IPv4Network("10.1.2.0/24"))
        self.assertEqual(index, 2)

    def test_full_wildcard_is_default_route(self):
        network, _ = parse_address(["10.1.2.3", "255.255.255.255"], 0)
        self.assertEqual(network, IPv4Network("0.0.0.0/0"))

    def test_zero_wildcard_is_host_route(self):
        network, _ = parse_address(["192.0.2.9", "0.0.0.0"], 0)
        self.assertEqual(network, IPv4Network("192.0.2.9/32"))

    def test_host_bits_are_masked(self):
        network, _ = parse_address(["10.20.30.40", "0.255.255.255"], 0)
        self.assertEqual(network, IPv4Network("10.0.0.0/8"))

    def test_missing_address(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address([], 0)
        self.assertIn("expected an address", str(ctx.exception))

    def test_host_without_address(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address(["host"], 0)
        self.assertIn("requires an IPv4 address", str(ctx.exception))

    def test_invalid_address(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address(["999.1.1.1", "0.0.0.0"], 0)
        self.assertIn("invalid IPv4 address '999.1.1.1'", str(ctx.exception))

    def test_missing_wildcard(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address(["10.0.0.1"], 0)
        self.assertIn("expected a wildcard mask", str(ctx.exception))

    def test_invalid_wildcard(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address(["10.0.0.1", "not-a-mask"], 0)
        self.assertIn("invalid IPv4 wildcard mask 'not-a-mask'", str(ctx.exception))

    def test_non_contiguous_wildcard(self):
        with self.assertRaises(ValueError) as ctx:
            parse_address(["10.0.0.1", "255.0.255.0"], 0)
        self.assertIn("non-contiguous wildcard mask '255.0.255.0'", str(ctx.exception))

    def test_address_case_insensitive_keywords(self):
        network, index = parse_address(["ANY"], 0)
        self.assertEqual(network, IPv4Network("0.0.0.0/0"))
        self.assertEqual(index, 1)
        network, index = parse_address(["HOST", "10.0.0.1"], 0)
        self.assertEqual(network, IPv4Network("10.0.0.1/32"))
        self.assertEqual(index, 2)


class PortTests(unittest.TestCase):
    def test_no_port_operator(self):
        spec, index = parse_port(["host", "10.0.0.1"], 0)
        self.assertIsNone(spec)
        self.assertEqual(index, 0)

    def test_eq_numeric(self):
        spec, index = parse_port(["eq", "443"], 0)
        self.assertEqual(spec, PortSpec("eq", (443,)))
        self.assertEqual(index, 2)

    def test_service_names(self):
        for token, number in (
            ("www", 80),
            ("https", 443),
            ("ssh", 22),
            ("telnet", 23),
            ("smtp", 25),
            ("domain", 53),
            ("bootps", 67),
            ("bootpc", 68),
            ("tftp", 69),
            ("ntp", 123),
            ("snmp", 161),
            ("syslog", 514),
            ("isakmp", 500),
        ):
            with self.subTest(token=token):
                spec, _ = parse_port(["eq", token], 0)
                self.assertEqual(spec, PortSpec("eq", (number,)))

    def test_uppercase_operator_and_service(self):
        spec, _ = parse_port(["EQ", "HTTPS"], 0)
        self.assertEqual(spec, PortSpec("eq", (443,)))

    def test_unknown_service_name(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["eq", "wibble"], 0)
        self.assertIn("invalid port 'wibble'", str(ctx.exception))

    def test_port_out_of_range(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["eq", "65536"], 0)
        self.assertIn("outside 0..65535", str(ctx.exception))

    def test_port_boundaries_allowed(self):
        self.assertEqual(parse_port(["eq", "0"], 0)[0], PortSpec("eq", (0,)))
        self.assertEqual(parse_port(["eq", "65535"], 0)[0], PortSpec("eq", (65535,)))

    def test_negative_port_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["eq", "-1"], 0)
        self.assertIn("invalid port '-1'", str(ctx.exception))

    def test_operator_missing_value(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["eq"], 0)
        self.assertIn("eq requires a port", str(ctx.exception))

    def test_neq_lt_gt(self):
        self.assertEqual(parse_port(["neq", "80"], 0)[0], PortSpec("neq", (80,)))
        self.assertEqual(parse_port(["lt", "1024"], 0)[0], PortSpec("lt", (1024,)))
        self.assertEqual(parse_port(["gt", "1024"], 0)[0], PortSpec("gt", (1024,)))

    def test_range(self):
        spec, index = parse_port(["range", "100", "200"], 0)
        self.assertEqual(spec, PortSpec("range", (100, 200)))
        self.assertEqual(index, 3)

    def test_range_missing_values(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["range", "100"], 0)
        self.assertIn("range requires two ports", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            parse_port(["range"], 0)
        self.assertIn("range requires two ports", str(ctx.exception))

    def test_reversed_range(self):
        with self.assertRaises(ValueError) as ctx:
            parse_port(["range", "200", "100"], 0)
        self.assertIn("reversed", str(ctx.exception))

    def test_range_service_names(self):
        spec, _ = parse_port(["range", "ssh", "telnet"], 0)
        self.assertEqual(spec, PortSpec("range", (22, 23)))

    def test_intervals(self):
        self.assertEqual(PortSpec("eq", (443,)).intervals(), [(443, 443)])
        self.assertEqual(PortSpec("neq", (80,)).intervals(), [(0, 79), (81, 65535)])
        self.assertEqual(PortSpec("neq", (0,)).intervals(), [(1, 65535)])
        self.assertEqual(PortSpec("neq", (65535,)).intervals(), [(0, 65534)])
        self.assertEqual(PortSpec("lt", (80,)).intervals(), [(0, 79)])
        self.assertEqual(PortSpec("lt", (0,)).intervals(), [])
        self.assertEqual(PortSpec("gt", (80,)).intervals(), [(81, 65535)])
        self.assertEqual(PortSpec("gt", (65535,)).intervals(), [])
        self.assertEqual(PortSpec("range", (10, 20)).intervals(), [(10, 20)])

    def test_port_spec_text(self):
        self.assertEqual(PortSpec("eq", (443,)).text(), "eq 443")
        self.assertEqual(PortSpec("range", (100, 200)).text(), "range 100 200")


class AclEntryTests(unittest.TestCase):
    def test_standard_any(self):
        entry = parse_acl_entry(["permit", "any"], "standard", 4)
        self.assertEqual(entry.protocol, "ip")
        self.assertEqual(entry.source, IPv4Network("0.0.0.0/0"))
        self.assertEqual(entry.destination, IPv4Network("0.0.0.0/0"))
        self.assertIsNone(entry.source_port)
        self.assertIsNone(entry.destination_port)
        self.assertFalse(entry.log)
        self.assertEqual(entry.line, 4)

    def test_standard_host_with_log(self):
        entry = parse_acl_entry(["deny", "host", "10.0.0.9", "log"], "standard", 5)
        self.assertEqual(entry.action, "deny")
        self.assertEqual(entry.source, IPv4Network("10.0.0.9/32"))
        self.assertTrue(entry.log)

    def test_standard_wildcard_log_input(self):
        entry = parse_acl_entry(["permit", "10.0.0.0", "0.255.255.255", "log-input"], "standard", 6)
        self.assertEqual(entry.source, IPv4Network("10.0.0.0/8"))
        self.assertTrue(entry.log)
        self.assertEqual(entry.text(), "permit ip src 10.0.0.0/8 dst 0.0.0.0/0 log")

    def test_standard_extra_token(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit", "any", "eq", "80"], "standard", 1)
        self.assertIn("unexpected token 'eq'", str(ctx.exception))

    def test_extended_tcp_destination_port(self):
        entry = parse_acl_entry(
            ["permit", "tcp", "any", "host", "192.0.2.10", "eq", "https", "log"],
            "extended",
            8,
        )
        self.assertEqual(entry.protocol, "tcp")
        self.assertEqual(entry.source, IPv4Network("0.0.0.0/0"))
        self.assertEqual(entry.destination, IPv4Network("192.0.2.10/32"))
        self.assertIsNone(entry.source_port)
        self.assertEqual(entry.destination_port, PortSpec("eq", (443,)))
        self.assertTrue(entry.log)
        self.assertEqual(
            entry.text(),
            "permit tcp src 0.0.0.0/0 dst 192.0.2.10/32 dport eq 443 log",
        )

    def test_extended_source_port(self):
        entry = parse_acl_entry(
            ["permit", "udp", "any", "range", "100", "200", "any"], "extended", 9
        )
        self.assertEqual(entry.source_port, PortSpec("range", (100, 200)))
        self.assertIsNone(entry.destination_port)
        self.assertEqual(entry.text(), "permit udp src 0.0.0.0/0 dst 0.0.0.0/0 sport range 100 200")

    def test_extended_both_ports(self):
        entry = parse_acl_entry(
            ["permit", "tcp", "any", "eq", "80", "any", "eq", "443"], "extended", 10
        )
        self.assertEqual(entry.source_port, PortSpec("eq", (80,)))
        self.assertEqual(entry.destination_port, PortSpec("eq", (443,)))

    def test_extended_ip_without_ports(self):
        entry = parse_acl_entry(["deny", "ip", "any", "any"], "extended", 11)
        self.assertEqual(entry.protocol, "ip")
        self.assertEqual(entry.action, "deny")
        self.assertEqual(entry.text(), "deny ip src 0.0.0.0/0 dst 0.0.0.0/0")

    def test_extended_icmp(self):
        entry = parse_acl_entry(["permit", "icmp", "10.0.0.0", "0.0.0.255", "any"], "extended", 12)
        self.assertEqual(entry.protocol, "icmp")
        self.assertEqual(entry.source, IPv4Network("10.0.0.0/24"))

    def test_extended_ip_with_port_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit", "ip", "any", "eq", "80", "any"], "extended", 1)
        self.assertIn("protocol ip does not take port specifiers", str(ctx.exception))

    def test_extended_icmp_with_port_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit", "icmp", "any", "any", "eq", "80"], "extended", 1)
        self.assertIn("protocol icmp does not take port specifiers", str(ctx.exception))

    def test_extended_unsupported_protocol(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit", "gre", "any", "any"], "extended", 1)
        self.assertIn("unsupported protocol 'gre'", str(ctx.exception))

    def test_extended_missing_protocol(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit"], "extended", 1)
        self.assertIn("expected a protocol", str(ctx.exception))

    def test_extended_extra_token(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["permit", "tcp", "any", "any", "time-range", "WORK"], "extended", 1)
        self.assertIn("unexpected token 'time-range'", str(ctx.exception))

    def test_uppercase_keywords_are_normalized(self):
        entry = parse_acl_entry(["PERMIT", "TCP", "ANY", "EQ", "WWW", "ANY"], "extended", 3)
        self.assertEqual(entry.action, "permit")
        self.assertEqual(entry.protocol, "tcp")
        self.assertEqual(entry.source_port, PortSpec("eq", (80,)))
        self.assertEqual(entry.text(), "permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 sport eq 80")

    def test_invalid_action(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry(["allow", "any"], "standard", 1)
        self.assertIn("expected 'permit' or 'deny'", str(ctx.exception))

    def test_empty_entry(self):
        with self.assertRaises(ValueError) as ctx:
            parse_acl_entry([], "standard", 1)
        self.assertIn("empty ACL entry", str(ctx.exception))

    def test_match_key_excludes_log(self):
        first = parse_acl_entry(["permit", "any"], "standard", 1)
        second = parse_acl_entry(["permit", "any", "log"], "standard", 2)
        self.assertEqual(first.match_key(), second.match_key())
        self.assertNotEqual(first, second)


class PrefixListConfigTests(ParseMixin, unittest.TestCase):
    def test_ip_prefix_list_syntax(self):
        config = self.parse("ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n")
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual(entry.list_name, "EDGE-IN")
        self.assertEqual(entry.seq, 10)
        self.assertEqual(entry.action, "permit")
        self.assertEqual(entry.network, IPv4Network("10.0.0.0/8"))
        self.assertIsNone(entry.ge)
        self.assertEqual(entry.le, 24)
        self.assertEqual(entry.text(), "seq 10 permit 10.0.0.0/8 le 24")
        self.assertEqual(config.errors, [])

    def test_short_prefix_list_syntax(self):
        config = self.parse("prefix-list EDGE-OUT seq 5 deny 0.0.0.0/0\n")
        self.assertEqual(config.prefix_lists[0].entries[0].seq, 5)
        self.assertEqual(config.prefix_lists[0].entries[0].action, "deny")

    def test_auto_sequence_numbers(self):
        config = self.parse(
            "ip prefix-list P permit 10.0.0.0/8\n"
            "ip prefix-list P permit 10.1.0.0/16\n"
            "ip prefix-list P permit 10.2.0.0/16\n"
        )
        self.assertEqual([entry.seq for entry in config.prefix_lists[0].entries], [5, 10, 15])

    def test_auto_sequence_after_explicit(self):
        config = self.parse(
            "ip prefix-list P seq 100 permit 10.0.0.0/8\nip prefix-list P permit 10.1.0.0/16\n"
        )
        self.assertEqual([entry.seq for entry in config.prefix_lists[0].entries], [100, 105])

    def test_duplicate_sequence_is_parse_error(self):
        config = self.parse(
            "ip prefix-list P seq 10 permit 10.0.0.0/8\nip prefix-list P seq 10 deny 10.1.0.0/16\n"
        )
        self.assertEqual(len(config.errors), 1)
        self.assertEqual(config.errors[0].line, 2)
        self.assertIn("duplicate sequence number 10", config.errors[0].message)
        self.assertIn("first at line 1", config.errors[0].message)
        self.assertEqual(len(config.prefix_lists[0].entries), 1)

    def test_invalid_sequence_number(self):
        config = self.parse("ip prefix-list P seq ten permit 10.0.0.0/8\n")
        self.assertIn("invalid sequence number 'ten'", config.errors[0].message)

    def test_sequence_out_of_range(self):
        config = self.parse("ip prefix-list P seq 4294967295 permit 10.0.0.0/8\n")
        self.assertIn("sequence number 4294967295 is outside", config.errors[0].message)

    def test_sequence_missing_value(self):
        config = self.parse("ip prefix-list P seq\n")
        self.assertIn("'seq' requires a sequence number", config.errors[0].message)

    def test_missing_name(self):
        config = self.parse("ip prefix-list\n")
        self.assertIn("expected a prefix-list name", config.errors[0].message)

    def test_missing_action(self):
        config = self.parse("ip prefix-list P\n")
        self.assertIn("expected 'permit' or 'deny'", config.errors[0].message)

    def test_invalid_action(self):
        config = self.parse("ip prefix-list P allow 10.0.0.0/8\n")
        self.assertIn("expected 'permit' or 'deny', got 'allow'", config.errors[0].message)

    def test_missing_prefix(self):
        config = self.parse("ip prefix-list P seq 10 permit\n")
        self.assertIn("expected a prefix", config.errors[0].message)

    def test_prefix_without_length(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0\n")
        self.assertIn("missing /length", config.errors[0].message)

    def test_invalid_prefix_address(self):
        config = self.parse("ip prefix-list P permit 300.0.0.0/8\n")
        self.assertIn("invalid IPv4 prefix address '300.0.0.0'", config.errors[0].message)

    def test_invalid_prefix_length_token(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/xx\n")
        self.assertIn("invalid prefix length 'xx'", config.errors[0].message)

    def test_prefix_length_out_of_range(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/33\n")
        self.assertIn("prefix length 33 is outside 0..32", config.errors[0].message)

    def test_host_bits_normalized(self):
        config = self.parse("ip prefix-list P permit 10.1.2.3/8\n")
        self.assertEqual(config.prefix_lists[0].entries[0].network, IPv4Network("10.0.0.0/8"))

    def test_ge_le_both(self):
        config = self.parse("ip prefix-list P seq 10 permit 10.0.0.0/8 ge 16 le 24\n")
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual((entry.ge, entry.le, entry.low, entry.high), (16, 24, 16, 24))
        self.assertEqual(entry.text(), "seq 10 permit 10.0.0.0/8 ge 16 le 24")

    def test_ge_only(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 ge 16\n")
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual((entry.ge, entry.le, entry.low, entry.high), (16, None, 16, 32))

    def test_le_only(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 le 16\n")
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual((entry.ge, entry.le, entry.low, entry.high), (None, 16, 8, 16))

    def test_ge_le_any_order(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 le 24 ge 16\n")
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual((entry.ge, entry.le), (16, 24))

    def test_ge_below_prefix_length(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/16 ge 8\n")
        self.assertIn("ge 8 is below prefix length 16", config.errors[0].message)

    def test_le_below_prefix_length(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/16 le 8\n")
        self.assertIn("le 8 is below prefix length 16", config.errors[0].message)

    def test_ge_greater_than_le(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 ge 24 le 16\n")
        self.assertIn("ge 24 is greater than le 16", config.errors[0].message)

    def test_ge_out_of_range(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 ge 33\n")
        self.assertIn("ge 33 is outside 0..32", config.errors[0].message)

    def test_le_invalid_token(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 le x\n")
        self.assertIn("invalid le value 'x'", config.errors[0].message)

    def test_duplicate_ge(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 ge 16 ge 20\n")
        self.assertIn("duplicate ge", config.errors[0].message)

    def test_duplicate_le(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 le 16 le 20\n")
        self.assertIn("duplicate le", config.errors[0].message)

    def test_ge_missing_value(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 ge\n")
        self.assertIn("ge requires a value", config.errors[0].message)

    def test_unexpected_token(self):
        config = self.parse("ip prefix-list P permit 10.0.0.0/8 extra\n")
        self.assertIn("unexpected token 'extra'", config.errors[0].message)

    def test_uppercase_keywords(self):
        config = self.parse("IP PREFIX-LIST P SEQ 10 PERMIT 10.0.0.0/8 LE 24\n")
        self.assertEqual(config.errors, [])
        entry = config.prefix_lists[0].entries[0]
        self.assertEqual((entry.list_name, entry.seq, entry.action), ("P", 10, "permit"))

    def test_two_prefix_lists_keep_appearance_order(self):
        config = self.parse(
            "ip prefix-list Z permit 10.0.0.0/8\n"
            "ip prefix-list A permit 192.168.0.0/16\n"
            "ip prefix-list Z permit 172.16.0.0/12\n"
        )
        self.assertEqual([item.name for item in config.prefix_lists], ["Z", "A"])
        self.assertEqual(len(config.prefix_lists[0].entries), 2)


class AclConfigTests(ParseMixin, unittest.TestCase):
    def test_named_extended_block(self):
        config = self.parse(
            "ip access-list extended EDGE-IN\n"
            " remark web egress\n"
            " permit tcp any host 192.0.2.10 eq https log\n"
            " deny ip any any\n"
        )
        self.assertEqual(config.errors, [])
        acl = config.acls[0]
        self.assertEqual(
            (acl.name, acl.kind, acl.line, acl.named), ("EDGE-IN", "extended", 1, True)
        )
        self.assertEqual(len(acl.entries), 2)
        self.assertEqual(acl.entries[0].line, 3)
        self.assertEqual(acl.entries[1].line, 4)

    def test_named_standard_block(self):
        config = self.parse("ip access-list standard MGMT\n permit host 10.0.0.5\n")
        acl = config.acls[0]
        self.assertEqual(acl.kind, "standard")
        self.assertEqual(acl.entries[0].protocol, "ip")

    def test_remark_only_acl_is_empty(self):
        config = self.parse("ip access-list standard EMPTY\n remark nothing here\n")
        self.assertEqual(config.errors, [])
        self.assertEqual(config.acls[0].entries, [])

    def test_blank_lines_inside_block(self):
        config = self.parse(
            "ip access-list extended P\n permit tcp any any eq 22\n\n permit tcp any any eq 443\n"
        )
        self.assertEqual(len(config.acls[0].entries), 2)

    def test_entries_without_indentation_still_attach(self):
        config = self.parse(
            "ip access-list extended P\n permit tcp any any eq 22\n deny ip any any\nhostname R1\n"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(len(config.acls[0].entries), 2)

    def test_bang_closes_block(self):
        config = self.parse(
            "ip access-list extended P\n permit tcp any any eq 22\n!\n permit tcp any any eq 443\n"
        )
        self.assertEqual(len(config.acls[0].entries), 1)
        self.assertEqual(config.errors[0].line, 4)
        self.assertIn("outside an access-list block", config.errors[0].message)

    def test_new_header_closes_block(self):
        config = self.parse(
            "ip access-list standard A\n permit any\nip access-list standard B\n deny any\n"
        )
        self.assertEqual([acl.name for acl in config.acls], ["A", "B"])
        self.assertEqual(len(config.acls[0].entries), 1)
        self.assertEqual(len(config.acls[1].entries), 1)

    def test_indented_top_level_keyword_closes_block(self):
        config = self.parse(
            "ip access-list standard A\n permit any\n ip prefix-list P permit 10.0.0.0/8\n"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(len(config.acls[0].entries), 1)
        self.assertEqual(config.prefix_lists[0].name, "P")

    def test_unexpected_indented_line_in_block(self):
        config = self.parse("ip access-list standard A\n permit any\n   frobnicate\n")
        self.assertEqual(config.errors[0].line, 3)
        self.assertIn("unexpected line inside ACL 'A'", config.errors[0].message)

    def test_unindented_unknown_line_closes_block(self):
        config = self.parse(
            "ip access-list standard A\n permit any\ninterface GigabitEthernet0/0\n permit any\n"
        )
        self.assertEqual(len(config.acls[0].entries), 1)
        self.assertEqual(config.errors[0].line, 4)

    def test_remark_inside_block_is_ignored(self):
        config = self.parse(
            "ip access-list extended P\n remark first\n  remark second\n permit tcp any any eq 22\n"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(len(config.acls[0].entries), 1)

    def test_bang_closes_block_even_when_indented(self):
        config = self.parse(
            "ip access-list extended P\n remark first\n ! separated\n permit tcp any any eq 22\n"
        )
        self.assertEqual(config.errors[0].line, 4)
        self.assertIn("outside an access-list block", config.errors[0].message)
        self.assertEqual(config.acls[0].entries, [])

    def test_entry_outside_block(self):
        config = self.parse("permit tcp any any eq 22\n")
        self.assertEqual(config.errors[0].message, "ACL entry outside an access-list block")

    def test_invalid_ace_in_block(self):
        config = self.parse(
            "ip access-list extended P\n"
            " permit tcp any host 192.0.2.1 eq\n"
            " permit tcp any any eq 22\n"
        )
        self.assertEqual(len(config.errors), 1)
        self.assertEqual(config.errors[0].line, 2)
        self.assertIn("eq requires a port", config.errors[0].message)
        self.assertEqual(len(config.acls[0].entries), 1)

    def test_header_wrong_token_count(self):
        config = self.parse("ip access-list extended\n")
        self.assertIn("expected: ip access-list standard|extended NAME", config.errors[0].message)
        config = self.parse("ip access-list extended P extra\n")
        self.assertIn("expected: ip access-list standard|extended NAME", config.errors[0].message)

    def test_header_invalid_type(self):
        config = self.parse("ip access-list mixed P\n")
        self.assertIn("expected 'standard' or 'extended' ACL type", config.errors[0].message)

    def test_duplicate_named_acl(self):
        config = self.parse(
            "ip access-list extended P\n"
            " permit ip any any\n"
            "ip access-list standard P\n"
            " permit any\n"
        )
        self.assertEqual(len(config.errors), 2)
        self.assertEqual(config.errors[0].line, 3)
        self.assertIn("ACL 'P' is already defined at line 1", config.errors[0].message)
        self.assertEqual(config.errors[1].line, 4)
        self.assertIn("outside an access-list block", config.errors[1].message)
        self.assertEqual(len(config.acls), 1)

    def test_classic_standard_numbers(self):
        for number in (1, 10, 99, 1300, 1999):
            with self.subTest(number=number):
                config = self.parse("access-list {} permit any\n".format(number))
                self.assertEqual(config.errors, [])
                self.assertEqual(config.acls[0].kind, "standard")
                self.assertEqual(config.acls[0].name, str(number))
                self.assertFalse(config.acls[0].named)

    def test_classic_extended_numbers(self):
        for number in (100, 101, 199, 2000, 2699):
            with self.subTest(number=number):
                config = self.parse("access-list {} permit tcp any any eq 22\n".format(number))
                self.assertEqual(config.errors, [])
                self.assertEqual(config.acls[0].kind, "extended")

    def test_invalid_classic_numbers(self):
        for number in (0, 500, 1299, 2700, 99999):
            with self.subTest(number=number):
                config = self.parse("access-list {} permit any\n".format(number))
                self.assertIn("invalid ACL number", config.errors[0].message)

    def test_classic_non_numeric(self):
        config = self.parse("access-list OUTSIDE permit any\n")
        self.assertIn("expected a numeric ACL number", config.errors[0].message)

    def test_classic_missing_token(self):
        config = self.parse("access-list\n")
        self.assertIn("expected a numeric ACL number", config.errors[0].message)

    def test_classic_lines_append(self):
        config = self.parse("access-list 10 permit host 10.0.0.5\naccess-list 10 deny any\n")
        self.assertEqual(len(config.acls), 1)
        self.assertEqual(len(config.acls[0].entries), 2)
        self.assertEqual(config.acls[0].line, 1)

    def test_classic_conflicts_with_named(self):
        config = self.parse(
            "ip access-list standard 10\n permit any\naccess-list 10 permit host 10.0.0.5\n"
        )
        self.assertEqual(config.errors[0].line, 3)
        self.assertIn("ACL '10' is already defined at line 1", config.errors[0].message)

    def test_classic_entry_parse_error_creates_acl(self):
        config = self.parse("access-list 10 permit host\n")
        self.assertEqual(len(config.errors), 1)
        self.assertEqual(len(config.acls), 1)
        self.assertEqual(config.acls[0].entries, [])

    def test_named_acl_entry_inline_not_supported(self):
        config = self.parse("ip access-list extended P permit tcp any any\n")
        self.assertIn("expected: ip access-list standard|extended NAME", config.errors[0].message)


class RouteConfigTests(ParseMixin, unittest.TestCase):
    def parse_route_line(self, line: str):
        config = self.parse(line + "\n")
        return config

    def test_dotted_mask_next_hop(self):
        config = self.parse_route_line("ip route 10.9.0.0 255.255.0.0 192.168.1.2")
        route = config.routes[0]
        self.assertEqual(route.network, IPv4Network("10.9.0.0/16"))
        self.assertEqual(str(route.next_hop), "192.168.1.2")
        self.assertIsNone(route.interface)
        self.assertEqual(route.distance, 1)
        self.assertIsNone(route.name)
        self.assertEqual(route.text(), "ip route 10.9.0.0/16 via 192.168.1.2 distance 1")

    def test_cidr_destination(self):
        config = self.parse_route_line("ip route 10.8.0.0/16 192.168.1.2")
        self.assertEqual(config.routes[0].network, IPv4Network("10.8.0.0/16"))

    def test_slash_mask_token(self):
        config = self.parse_route_line("ip route 10.8.0.0 /16 192.168.1.2")
        self.assertEqual(config.routes[0].network, IPv4Network("10.8.0.0/16"))

    def test_default_route(self):
        config = self.parse_route_line("ip route 0.0.0.0 0.0.0.0 192.168.1.1")
        self.assertEqual(config.routes[0].network, IPv4Network("0.0.0.0/0"))

    def test_host_route(self):
        config = self.parse_route_line("ip route 192.0.2.5 255.255.255.255 192.168.1.1")
        self.assertEqual(config.routes[0].network, IPv4Network("192.0.2.5/32"))

    def test_host_bits_masked(self):
        config = self.parse_route_line("ip route 10.9.3.4 255.255.0.0 192.168.1.2")
        self.assertEqual(config.routes[0].network, IPv4Network("10.9.0.0/16"))

    def test_distance_and_name(self):
        config = self.parse_route_line("ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP")
        route = config.routes[0]
        self.assertEqual(route.distance, 10)
        self.assertEqual(route.name, "BACKUP")

    def test_interface_only(self):
        config = self.parse_route_line("ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1")
        route = config.routes[0]
        self.assertIsNone(route.next_hop)
        self.assertEqual(route.interface, "GigabitEthernet0/1")
        self.assertEqual(route.text(), "ip route 192.168.50.0/24 dev GigabitEthernet0/1 distance 1")

    def test_interface_and_next_hop(self):
        config = self.parse_route_line(
            "ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1 192.168.1.9 20"
        )
        route = config.routes[0]
        self.assertEqual(route.interface, "GigabitEthernet0/1")
        self.assertEqual(str(route.next_hop), "192.168.1.9")
        self.assertEqual(route.distance, 20)

    def test_permanent_track_tag(self):
        config = self.parse_route_line(
            "ip route 10.0.0.0 255.0.0.0 192.168.1.2 permanent track 12 tag 99"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(config.routes[0].distance, 1)

    def test_route_name_before_distance(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.2 name FLOAT 10")
        self.assertEqual(config.routes[0].name, "FLOAT")
        self.assertEqual(config.routes[0].distance, 10)

    def test_uppercase_keywords(self):
        config = self.parse_route_line(
            "IP ROUTE 10.0.0.0 255.0.0.0 192.168.1.2 NAME BACKUP PERMANENT"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(config.routes[0].name, "BACKUP")

    def test_missing_tokens(self):
        for line in ("ip route", "ip route 10.0.0.0"):
            with self.subTest(line=line):
                config = self.parse_route_line(line)
                self.assertTrue(config.errors)
                self.assertIn("expected destination, mask and next hop", config.errors[0].message)

    def test_missing_hop(self):
        config = self.parse_route_line("ip route 10.77.0.0 255.255.0.0")
        self.assertIn("expected an interface or next hop", config.errors[0].message)

    def test_non_contiguous_mask(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.255.0 192.168.1.1")
        self.assertIn("non-contiguous netmask '255.0.255.0'", config.errors[0].message)

    def test_invalid_mask_token(self):
        config = self.parse_route_line("ip route 10.0.0.0 wibble 192.168.1.1")
        self.assertIn("invalid IPv4 netmask 'wibble'", config.errors[0].message)
        config = self.parse_route_line("ip route 10.0.0.0 /xx 192.168.1.1")
        self.assertIn("invalid route mask '/xx'", config.errors[0].message)

    def test_mask_length_out_of_range(self):
        config = self.parse_route_line("ip route 10.0.0.0 /33 192.168.1.1")
        self.assertIn("route mask length 33 is outside 0..32", config.errors[0].message)

    def test_invalid_destination(self):
        config = self.parse_route_line("ip route 10.0.0.999/24 192.168.1.1")
        self.assertIn("invalid route destination '10.0.0.999/24'", config.errors[0].message)
        config = self.parse_route_line("ip route 10.0.0.999 255.0.0.0 192.168.1.1")
        self.assertIn("invalid IPv4 route destination '10.0.0.999'", config.errors[0].message)

    def test_keyword_as_first_hop_rejected(self):
        for token in ("name", "permanent", "track", "tag", "10"):
            with self.subTest(token=token):
                config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 {}".format(token))
                self.assertIn("expected an interface or next hop", config.errors[0].message)

    def test_distance_bounds(self):
        for value in ("0", "256"):
            with self.subTest(value=value):
                config = self.parse_route_line(
                    "ip route 10.0.0.0 255.0.0.0 192.168.1.1 {}".format(value)
                )
                self.assertIn(
                    "route distance {} is outside 1..255".format(value), config.errors[0].message
                )

    def test_duplicate_distance(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 10 20")
        self.assertIn("duplicate route distance", config.errors[0].message)

    def test_track_and_tag_validation(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 track x")
        self.assertIn("track requires a number", config.errors[0].message)
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 tag 0")
        self.assertIn("tag value 0 is outside", config.errors[0].message)
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 track")
        self.assertIn("track requires a number", config.errors[0].message)

    def test_name_missing_value(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 name")
        self.assertIn("'name' requires a value", config.errors[0].message)

    def test_duplicate_name(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 name A name B")
        self.assertIn("duplicate route name", config.errors[0].message)

    def test_unexpected_token(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 192.168.1.1 metric 5")
        self.assertIn("unexpected token 'metric'", config.errors[0].message)

    def test_next_hop_invalid_ip(self):
        config = self.parse_route_line("ip route 10.0.0.0 255.0.0.0 GigabitEthernet0/1 999.1.1.1")
        self.assertEqual(config.errors[0].line, 1)
        self.assertIn("unexpected token '999.1.1.1'", config.errors[0].message)
        self.assertEqual(config.routes, [])


class ConfigFileTests(TempDirTestCase):
    def test_parse_file_and_line_count(self):
        path = self.write(
            "clean.cfg",
            "! comment\nip prefix-list P permit 10.0.0.0/8\nip route 0.0.0.0 0.0.0.0 192.168.1.1\n",
        )
        config = parse_config(path)
        self.assertEqual(config.path, path)
        self.assertEqual(config.lines, 3)
        self.assertEqual(len(config.prefix_lists), 1)
        self.assertEqual(len(config.routes), 1)

    def test_empty_file(self):
        path = self.write("empty.cfg", "")
        config = parse_config(path)
        self.assertEqual(config.lines, 0)
        self.assertEqual(config.prefix_lists, [])
        self.assertEqual(config.acls, [])
        self.assertEqual(config.routes, [])
        self.assertEqual(config.errors, [])

    def test_crlf_lines(self):
        path = self.write(
            "crlf.cfg",
            b"ip prefix-list P seq 10 permit 10.0.0.0/8\r\n"
            b"ip route 10.0.0.0 255.0.0.0 192.168.1.1\r\n",
        )
        config = parse_config(path)
        self.assertEqual(config.errors, [])
        self.assertEqual(len(config.prefix_lists[0].entries), 1)
        self.assertEqual(len(config.routes), 1)

    def test_missing_file(self):
        with self.assertRaises(InputError) as ctx:
            parse_config(str(self.tmp / "missing.cfg"))
        self.assertIn("no such file", str(ctx.exception))

    def test_directory_input(self):
        with self.assertRaises(InputError) as ctx:
            parse_config(str(self.tmp))
        self.assertIn("is a directory", str(ctx.exception))

    def test_invalid_utf8(self):
        path = self.write("bad.cfg", b"ip route \xff\xfe\n")
        with self.assertRaises(InputError) as ctx:
            parse_config(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_unrecognized_lines_are_ignored(self):
        config = self.parse(
            "hostname R1\n"
            "!\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.168.1.1 255.255.255.0\n"
            "no ip domain-lookup\n"
            "service timestamps log datetime msec\n"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(config.routes, [])
        self.assertEqual(config.prefix_lists, [])
        self.assertEqual(config.acls, [])

    def test_indented_top_level_commands_are_still_parsed(self):
        config = self.parse(
            "interface GigabitEthernet0/0\n ip route 10.0.0.0 255.0.0.0 192.168.1.1\n"
        )
        self.assertEqual(config.errors, [])
        self.assertEqual(len(config.routes), 1)

    def test_multiple_errors_keep_order(self):
        config = self.parse(
            "ip prefix-list P permit 10.0.0.0/33\n"
            "ip prefix-list Q permit 10.0.0.0/8\n"
            "access-list 10 permit host\n"
        )
        self.assertEqual([error.line for error in config.errors], [1, 3])
        self.assertEqual([item.name for item in config.prefix_lists], ["Q"])
        self.assertEqual(config.acls[0].entries, [])

    def test_unrecognized_prefix_like_line_ignored(self):
        config = self.parse("ip prefix-lists P permit 10.0.0.0/8\n")
        self.assertEqual(config.errors, [])
        self.assertEqual(config.prefix_lists, [])


if __name__ == "__main__":
    unittest.main()
