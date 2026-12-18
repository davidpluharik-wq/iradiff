"""Findings and configuration diffs for parsed router configs."""

from __future__ import annotations

from difflib import SequenceMatcher
from typing import Dict, List, Optional, Sequence, Tuple

from iradiff.errors import InputError
from iradiff.model import (
    Acl,
    Change,
    Config,
    Diff,
    Finding,
    PrefixList,
)
from iradiff.parser import parse_config

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"


def load_valid_config(path: str) -> Config:
    config = parse_config(path)
    if config.errors:
        first = config.errors[0]
        raise InputError("{}:{}: {}".format(path, first.line, first.message))
    return config


def analyze_findings(config: Config) -> List[Finding]:
    findings: List[Finding] = []
    for error in config.errors:
        findings.append(Finding(error.line, SEVERITY_ERROR, "parse-error", error.message))
    for prefix_list in config.prefix_lists:
        _prefix_list_findings(prefix_list, findings)
    for acl in config.acls:
        _acl_findings(acl, findings)
    _route_findings(config, findings)
    findings.sort(key=lambda finding: (finding.line, finding.code, finding.message))
    return findings


def _prefix_list_findings(prefix_list: PrefixList, findings: List[Finding]) -> None:
    entries = prefix_list.sorted_entries()
    for index, entry in enumerate(entries):
        earlier_entries = entries[:index]
        duplicate = next(
            (
                earlier
                for earlier in earlier_entries
                if earlier.action == entry.action and earlier.same_match(entry)
            ),
            None,
        )
        if duplicate is not None:
            findings.append(
                Finding(
                    entry.line,
                    SEVERITY_WARNING,
                    "prefix-list-duplicate",
                    "seq {} duplicates seq {} at line {}".format(
                        entry.seq, duplicate.seq, duplicate.line
                    ),
                )
            )
            continue
        shadow = next(
            (earlier for earlier in earlier_entries if earlier.contains(entry)),
            None,
        )
        if shadow is not None:
            findings.append(
                Finding(
                    entry.line,
                    SEVERITY_WARNING,
                    "prefix-list-shadowed",
                    "seq {} is shadowed by seq {} at line {}".format(
                        entry.seq, shadow.seq, shadow.line
                    ),
                )
            )


def _acl_findings(acl: Acl, findings: List[Finding]) -> None:
    if not acl.entries:
        findings.append(
            Finding(
                acl.line,
                SEVERITY_WARNING,
                "acl-empty",
                "ACL '{}' has no entries".format(acl.name),
            )
        )
        return
    for index, entry in enumerate(acl.entries):
        earlier_entries = acl.entries[:index]
        duplicate = next(
            (earlier for earlier in earlier_entries if earlier.match_key() == entry.match_key()),
            None,
        )
        if duplicate is not None:
            findings.append(
                Finding(
                    entry.line,
                    SEVERITY_WARNING,
                    "acl-duplicate",
                    "entry duplicates entry at line {}".format(duplicate.line),
                )
            )
            continue
        shadow = next((earlier for earlier in earlier_entries if earlier.covers(entry)), None)
        if shadow is not None:
            findings.append(
                Finding(
                    entry.line,
                    SEVERITY_WARNING,
                    "acl-shadowed",
                    "entry is shadowed by earlier entry at line {}".format(shadow.line),
                )
            )


def _route_findings(config: Config, findings: List[Finding]) -> None:
    for index, route in enumerate(config.routes):
        earlier_routes = config.routes[:index]
        duplicate = next(
            (
                earlier
                for earlier in earlier_routes
                if earlier.duplicate_key() == route.duplicate_key()
            ),
            None,
        )
        if duplicate is not None:
            findings.append(
                Finding(
                    route.line,
                    SEVERITY_WARNING,
                    "route-duplicate",
                    "route duplicates earlier route at line {}".format(duplicate.line),
                )
            )


def _sequence_changes(old: Sequence[str], new: Sequence[str]) -> List[Tuple[str, str]]:
    matcher = SequenceMatcher(a=list(old), b=list(new), autojunk=False)
    changes: List[Tuple[str, str]] = []
    for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag in ("delete", "replace"):
            changes.extend(("removed", item) for item in old[old_start:old_end])
        if tag in ("insert", "replace"):
            changes.extend(("added", item) for item in new[new_start:new_end])
    return changes


def _entry_changes(
    prefix: str,
    list_name: str,
    old: Sequence[str],
    new: Sequence[str],
) -> List[Change]:
    changes: List[Change] = []
    for direction, entry in _sequence_changes(old, new):
        changes.append(Change("{}-{}".format(prefix, direction), list_name, entry))
    return changes


def diff_configs(old: Config, new: Config) -> Diff:
    changes: List[Change] = []
    old_lists: Dict[str, PrefixList] = {item.name: item for item in old.prefix_lists}
    new_lists: Dict[str, PrefixList] = {item.name: item for item in new.prefix_lists}
    for name in sorted(set(old_lists) | set(new_lists)):
        old_texts: List[str] = []
        new_texts: List[str] = []
        if name in old_lists:
            old_texts = [entry.text() for entry in old_lists[name].sorted_entries()]
        if name in new_lists:
            new_texts = [entry.text() for entry in new_lists[name].sorted_entries()]
        changes.extend(_entry_changes("prefix-list-entry", name, old_texts, new_texts))

    old_acls: Dict[str, Acl] = {item.name: item for item in old.acls}
    new_acls: Dict[str, Acl] = {item.name: item for item in new.acls}
    for name in sorted(set(old_acls) | set(new_acls)):
        if name not in old_acls:
            acl = new_acls[name]
            changes.append(Change("acl-added", name, acl.kind))
            changes.extend(
                _entry_changes("acl-entry", name, [], [entry.text() for entry in acl.entries])
            )
            continue
        if name not in new_acls:
            acl = old_acls[name]
            changes.append(Change("acl-removed", name, acl.kind))
            changes.extend(
                _entry_changes("acl-entry", name, [entry.text() for entry in acl.entries], [])
            )
            continue
        changes.extend(
            _entry_changes(
                "acl-entry",
                name,
                [entry.text() for entry in old_acls[name].entries],
                [entry.text() for entry in new_acls[name].entries],
            )
        )

    old_routes = sorted({route.text() for route in old.routes})
    new_routes = sorted({route.text() for route in new.routes})
    for text in old_routes:
        if text not in new_routes:
            changes.append(Change("route-removed", None, text))
    for text in new_routes:
        if text not in old_routes:
            changes.append(Change("route-added", None, text))
    return Diff(old.path, new.path, changes, old, new)


def change_counts(changes: Sequence[Change]) -> Tuple[int, int, int]:
    added = sum(1 for change in changes if change.added)
    removed = len(changes) - added
    return added, removed, len(changes)


def summarize_findings(findings: Sequence[Finding]) -> Tuple[int, int, int]:
    errors = sum(1 for finding in findings if finding.severity == SEVERITY_ERROR)
    warnings = len(findings) - errors
    return errors, warnings, len(findings)


def first_error_line(config: Config) -> Optional[int]:
    if not config.errors:
        return None
    return config.errors[0].line
