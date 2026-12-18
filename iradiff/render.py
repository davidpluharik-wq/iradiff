"""Deterministic text and JSON rendering for iradiff."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from iradiff import __version__
from iradiff.analyze import change_counts, summarize_findings
from iradiff.model import (
    Acl,
    Change,
    Config,
    Diff,
    Finding,
    PortSpec,
    PrefixList,
    Route,
)


def plural(count: int, singular: str, plural_form: Optional[str] = None) -> str:
    if count == 1:
        return "{} {}".format(count, singular)
    if plural_form is None:
        plural_form = singular + "s"
    return "{} {}".format(count, plural_form)


def _split_summary(count: int, label: str) -> str:
    return plural(count, label)


def _route_key(route: Route) -> Tuple[Any, ...]:
    return (
        int(route.network.network_address),
        route.network.prefixlen,
        route.distance,
        route.interface or "",
        str(route.next_hop) if route.next_hop is not None else "",
        route.name or "",
        route.line,
    )


def sorted_prefix_lists(config: Config) -> List[PrefixList]:
    return sorted(config.prefix_lists, key=lambda item: item.name)


def sorted_acls(config: Config) -> List[Acl]:
    return sorted(config.acls, key=lambda item: item.name)


def sorted_routes(config: Config) -> List[Route]:
    return sorted(config.routes, key=_route_key)


def _port_to_dict(spec: Optional[PortSpec]) -> Optional[Dict[str, Any]]:
    if spec is None:
        return None
    return {"operator": spec.operator, "values": list(spec.values)}


def inventory_to_dict(config: Config) -> Dict[str, Any]:
    prefix_lists = []
    for item in sorted_prefix_lists(config):
        prefix_lists.append(
            {
                "name": item.name,
                "line": item.line,
                "entries": [
                    {
                        "seq": entry.seq,
                        "action": entry.action,
                        "prefix": entry.network.with_prefixlen,
                        "ge": entry.ge,
                        "le": entry.le,
                        "line": entry.line,
                    }
                    for entry in item.sorted_entries()
                ],
            }
        )
    acls = []
    for item in sorted_acls(config):
        acls.append(
            {
                "name": item.name,
                "kind": item.kind,
                "line": item.line,
                "entries": [
                    {
                        "line": entry.line,
                        "action": entry.action,
                        "protocol": entry.protocol,
                        "source": entry.source.with_prefixlen,
                        "source_port": _port_to_dict(entry.source_port),
                        "destination": entry.destination.with_prefixlen,
                        "destination_port": _port_to_dict(entry.destination_port),
                        "log": entry.log,
                        "text": entry.text(),
                    }
                    for entry in item.entries
                ],
            }
        )
    routes = [
        {
            "line": route.line,
            "prefix": route.network.with_prefixlen,
            "next_hop": str(route.next_hop) if route.next_hop is not None else None,
            "interface": route.interface,
            "distance": route.distance,
            "name": route.name,
        }
        for route in sorted_routes(config)
    ]
    return {
        "tool": "iradiff",
        "version": __version__,
        "command": "inventory",
        "config": config.path,
        "lines": config.lines,
        "prefix_lists": prefix_lists,
        "acls": acls,
        "routes": routes,
    }


def render_inventory(config: Config) -> str:
    lines: List[str] = [
        "Config inventory: {}".format(config.path),
        "Lines: {}".format(config.lines),
        "",
    ]
    prefix_lists = sorted_prefix_lists(config)
    lines.append("Prefix lists: {}".format(len(prefix_lists)))
    if not prefix_lists:
        lines.append("(none)")
    for item in prefix_lists:
        lines.append("- {} ({})".format(item.name, plural(len(item.entries), "entry", "entries")))
        for entry in item.sorted_entries():
            lines.append("  - {} (line {})".format(entry.text(), entry.line))
    lines.append("")
    acls = sorted_acls(config)
    lines.append("ACLs: {}".format(len(acls)))
    if not acls:
        lines.append("(none)")
    for item in acls:
        lines.append(
            "- {} ({}, {}, line {})".format(
                item.name, item.kind, plural(len(item.entries), "entry", "entries"), item.line
            )
        )
        for entry in item.entries:
            lines.append("  - line {}: {}".format(entry.line, entry.text()))
    lines.append("")
    routes = sorted_routes(config)
    lines.append("Static routes: {}".format(len(routes)))
    if not routes:
        lines.append("(none)")
    for route in routes:
        lines.append("- {} (line {})".format(route.text(), route.line))
    return "\n".join(lines) + "\n"


def check_to_dict(config: Config, findings: Sequence[Finding]) -> Dict[str, Any]:
    errors, warnings, total = summarize_findings(findings)
    return {
        "tool": "iradiff",
        "version": __version__,
        "command": "check",
        "config": config.path,
        "findings": [
            {
                "line": finding.line,
                "severity": finding.severity,
                "code": finding.code,
                "message": finding.message,
            }
            for finding in findings
        ],
        "summary": {"errors": errors, "warnings": warnings, "total": total},
    }


def render_check(config: Config, findings: Sequence[Finding]) -> str:
    if not findings:
        return "no findings ({}, {}, {})\n".format(
            plural(len(config.prefix_lists), "prefix list"),
            plural(len(config.acls), "ACL"),
            plural(len(config.routes), "static route"),
        )
    lines = [
        "{}:{}: {} {}: {}".format(
            config.path, finding.line, finding.severity, finding.code, finding.message
        )
        for finding in findings
    ]
    errors, warnings, total = summarize_findings(findings)
    lines.append(
        "{}: {}, {}".format(
            plural(total, "finding"),
            plural(errors, "error"),
            plural(warnings, "warning"),
        )
    )
    return "\n".join(lines) + "\n"


def render_change(change: Change) -> str:
    sign = "+" if change.added else "-"
    if change.kind.startswith("prefix-list-"):
        body = "prefix-list {}: {}".format(change.list_name, change.entry)
    elif change.kind in ("acl-added", "acl-removed"):
        body = "acl {} ({})".format(change.list_name, change.entry)
    elif change.kind.startswith("acl-"):
        body = "acl {}: {}".format(change.list_name, change.entry)
    else:
        body = change.entry
    return "{} {}".format(sign, body)


def diff_to_dict(diff: Diff) -> Dict[str, Any]:
    added, removed, total = change_counts(diff.changes)
    return {
        "tool": "iradiff",
        "version": __version__,
        "command": "diff",
        "old": diff.old_path,
        "new": diff.new_path,
        "changes": [
            {"kind": change.kind, "list": change.list_name, "entry": change.entry}
            for change in diff.changes
        ],
        "summary": {"added": added, "removed": removed, "total": total},
    }


def render_diff(diff: Diff) -> str:
    lines = ["Config diff: {} -> {}".format(diff.old_path, diff.new_path), ""]
    if not diff.changes:
        new = diff.new_config
        lines.append(
            "no changes ({}, {}, {})".format(
                plural(len(new.prefix_lists), "prefix list"),
                plural(len(new.acls), "ACL"),
                plural(len(new.routes), "static route"),
            )
        )
        return "\n".join(lines) + "\n"
    lines.extend(render_change(change) for change in diff.changes)
    added, removed, total = change_counts(diff.changes)
    lines.append("")
    lines.append("{}: {} added, {} removed".format(plural(total, "change"), added, removed))
    return "\n".join(lines) + "\n"


def stats_to_dict(config: Config, findings: Sequence[Finding]) -> Dict[str, Any]:
    prefix_lists = sorted_prefix_lists(config)
    acls = sorted_acls(config)
    routes = sorted_routes(config)
    errors, warnings, total = summarize_findings(findings)
    return {
        "tool": "iradiff",
        "version": __version__,
        "command": "stats",
        "config": config.path,
        "lines": config.lines,
        "prefix_lists": len(prefix_lists),
        "prefix_list_entries": sum(len(item.entries) for item in prefix_lists),
        "acls": len(acls),
        "acl_entries": sum(len(item.entries) for item in acls),
        "routes": len(routes),
        "findings": {"errors": errors, "warnings": warnings, "total": total},
    }


def render_stats(config: Config, findings: Sequence[Finding]) -> str:
    prefix_lists = sorted_prefix_lists(config)
    acls = sorted_acls(config)
    routes = sorted_routes(config)
    errors, warnings, total = summarize_findings(findings)
    prefix_entries = sum(len(item.entries) for item in prefix_lists)
    acl_entries = sum(len(item.entries) for item in acls)
    lines = [
        "Config stats: {}".format(config.path),
        "Lines: {}".format(config.lines),
        "Prefix lists: {} ({} entries)".format(len(prefix_lists), prefix_entries),
        "ACLs: {} ({} entries)".format(len(acls), acl_entries),
        "Static routes: {}".format(len(routes)),
        "Findings: {} ({}, {})".format(total, plural(errors, "error"), plural(warnings, "warning")),
    ]
    return "\n".join(lines) + "\n"
