"""Command line interface for iradiff."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from iradiff import __version__
from iradiff.analyze import analyze_findings, diff_configs, load_valid_config
from iradiff.errors import IradiffError
from iradiff.parser import parse_config
from iradiff.render import (
    check_to_dict,
    diff_to_dict,
    inventory_to_dict,
    render_check,
    render_diff,
    render_inventory,
    render_stats,
    stats_to_dict,
)


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("iradiff: {}\n".format(message))
        raise SystemExit(2)


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )


def _common_parent() -> CliParser:
    parent = CliParser(add_help=False)
    _add_common(parent)
    return parent


def build_parser() -> CliParser:
    parser = CliParser(
        prog="iradiff",
        description=(
            "Offline differ and linter for Cisco-style prefix-lists, ACLs and static "
            "routes: flags shadowed or duplicate entries and summarizes config changes."
        ),
    )
    parser.add_argument("--version", action="version", version="iradiff {}".format(__version__))
    _add_common(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    inventory = subparsers.add_parser(
        "inventory",
        parents=[_common_parent()],
        help="print prefix-lists, ACLs and static routes in canonical form",
        description=(
            "Print every prefix-list entry, ACL entry and static route in deterministic "
            "canonical form. Exits 2 if the config cannot be read or parsed."
        ),
    )
    inventory.add_argument("config", metavar="CONFIG", help="config file to read")
    inventory.set_defaults(func=cmd_inventory)

    check = subparsers.add_parser(
        "check",
        parents=[_common_parent()],
        help="report duplicate, shadowed, empty and malformed entries",
        description=(
            "Print one line per finding and exit 1 when any finding is reported "
            "(including parse errors), 0 when clean."
        ),
    )
    check.add_argument("config", metavar="CONFIG", help="config file to read")
    check.set_defaults(func=cmd_check)

    diff = subparsers.add_parser(
        "diff",
        parents=[_common_parent()],
        help="diff prefix-lists, ACL entries and static routes between two configs",
        description=(
            "Compare two parseable configs and print added and removed prefix-list "
            "entries, ACLs, ACL entries and static routes. Exits 1 when changes exist."
        ),
    )
    diff.add_argument("old", metavar="OLD", help="baseline config file")
    diff.add_argument("new", metavar="NEW", help="changed config file")
    diff.set_defaults(func=cmd_diff)

    stats = subparsers.add_parser(
        "stats",
        parents=[_common_parent()],
        help="print config and finding counts",
        description=(
            "Print line, prefix-list, ACL, static route and finding counts. "
            "Exits 2 if the config cannot be read or parsed."
        ),
    )
    stats.add_argument("config", metavar="CONFIG", help="config file to read")
    stats.set_defaults(func=cmd_stats)

    return parser


def cmd_inventory(args: argparse.Namespace) -> int:
    config = load_valid_config(args.config)
    if getattr(args, "json", False):
        dump_json(inventory_to_dict(config))
    else:
        sys.stdout.write(render_inventory(config))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    config = parse_config(args.config)
    findings = analyze_findings(config)
    if getattr(args, "json", False):
        dump_json(check_to_dict(config, findings))
    else:
        sys.stdout.write(render_check(config, findings))
    return 0 if not findings else 1


def cmd_diff(args: argparse.Namespace) -> int:
    old = load_valid_config(args.old)
    new = load_valid_config(args.new)
    diff = diff_configs(old, new)
    if getattr(args, "json", False):
        dump_json(diff_to_dict(diff))
    else:
        sys.stdout.write(render_diff(diff))
    return 1 if diff.changes else 0


def cmd_stats(args: argparse.Namespace) -> int:
    config = load_valid_config(args.config)
    findings = analyze_findings(config)
    if getattr(args, "json", False):
        dump_json(stats_to_dict(config, findings))
    else:
        sys.stdout.write(render_stats(config, findings))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (inventory, check, diff, stats)")
    try:
        return int(args.func(args))
    except IradiffError as exc:
        sys.stderr.write("iradiff: {}\n".format(exc))
        return 2
