# iradiff

[![CI](https://github.com/davidpluharik-wq/iradiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/iradiff/actions/workflows/ci.yml)

Offline differ and linter for Cisco-style prefix-lists, ACLs and static routes.
`iradiff` parses a deterministic subset of router configuration text, flags
duplicate, shadowed, empty and malformed entries and summarizes structural
changes between two configs.

## Purpose

Answer three questions about a router config without a device, a network
connection or a vendor tool:

- What prefix-list entries, ACL entries and static routes does this config
  actually contain, normalized?
- Which entries are duplicated, shadowed by an earlier entry, or malformed?
- What changed between two configs, in terms of prefix-list entries, ACLs, ACL
  entries and static routes?

`iradiff` is a read-only analysis tool. It reads text files, prints facts and
exits; it never connects to a device, calls an external program or writes a
file.

## Problem

Router configs are long, order-sensitive and easy to break by hand. A
shadowed ACL entry silently does nothing, a duplicated prefix-list entry
confuses the next reviewer, and a netmask typo or an out-of-range prefix length
is only noticed when traffic stops. Comparing two running configs with
`diff` mixes comments, timestamps and line order into the noise, so real
policy changes are hard to spot.

`iradiff` parses the relevant sections into a small deterministic model,
reports findings with exact line numbers, and diffs configs by structure
instead of by text.

## Features

- **Prefix-lists** in both `ip prefix-list NAME [seq N] permit|deny PREFIX
  [ge N] [le N]` and `prefix-list NAME ...` forms, with automatic sequence
  numbers (+5), duplicate sequence detection and normalized output.
- **ACLs**: named `ip access-list standard|extended NAME` blocks (with
  `remark`, `permit`, `deny` lines) and classic numbered
  `access-list N permit|deny ...` lines for standard ranges 1–99 / 1300–1999
  and extended ranges 100–199 / 2000–2699.
- **Extended ACL matching** for `ip`, `tcp`, `udp` and `icmp` with source and
  destination `any`, `host A.B.C.D` or wildcard addresses, port operators `eq`,
  `neq`, `lt`, `gt` and `range`, service names (`www`, `https`, `ssh`, `telnet`,
  `smtp`, `domain`, `bootps`, `bootpc`, `tftp`, `ntp`, `snmp`, `syslog`,
  `isakmp`) and `log` / `log-input`.
- **Static routes** via `ip route DEST MASK|/LEN [iface] [nexthop] [distance N]
  [name X] [permanent] [track N] [tag N]`, also accepting `A.B.C.D/LEN`.
- **Seven finding codes** for duplicates, shadowing, empty ACLs, duplicate
  routes and parse errors, each with a line number and message.
- **Structural diff** of prefix-list entries (matched by sequence order),
  whole ACLs, ACL entries and routes, printed as `+`/`-` lines with a summary.
- **Deterministic text and `--json` output** for every command, with `--json`
  accepted before or after the subcommand.
- **Zero runtime dependencies**, Python 3.9+, no network, no subprocesses, no
  writes.

## How it works

1. Each line is stripped; `!` comments and blank lines are ignored.
2. Recognized top-level commands are parsed:
   - `ip prefix-list NAME ...` and `prefix-list NAME ...` become
     `PrefixListEntry` records grouped by list name in appearance order.
   - `ip access-list standard|extended NAME` opens a named ACL block; following
     `remark` lines are skipped and `permit`/`deny` lines become entries until
     `!`, a new top-level keyword or an unindented unknown line closes it.
   - `access-list N permit|deny ...` appends entries to the classic numbered
     ACL, creating it on first use.
   - `ip route ...` becomes a `Route` with a normalized network, optional
     interface, next hop, distance (default 1), name and line number.
3. Unrecognized lines are ignored, so a snippet from a larger config works.
4. Prefix-list entries are ordered by `(seq, line)`; ACL entries keep file
   order, because ACLs are evaluated top to bottom.
5. `check` compares each entry against earlier entries in the same list or ACL.
   A duplicate (same action and match) is reported as a duplicate; otherwise an
   entry whose match space is contained in an earlier entry is reported as
   shadowed. Duplicate routes share network, next hop, interface and distance.
   Parse errors are reported as findings by `check` and as errors by commands
   that require a valid config.
6. `diff` compares prefix-list entries per list with `SequenceMatcher`, emits
   `acl-added`/`acl-removed` headers plus their entry changes, matches ACL
   entries per ACL in order, and compares routes as canonical text sets.

Prefix-list matching uses `low = ge or prefixlen` and `high = le`, or 32 when
only `ge` is present, or the prefix length when neither is present (matching
IOS: a bare prefix matches exactly that length). One entry contains another
when the other's network is a subnet and its `[low, high]` length range sits
inside the first entry's range. ACL entry A
covers entry B when A's protocol is `ip` or equals B's protocol, B's source
and destination networks are subnets of A's, and A's source and destination
port ranges contain B's. Port specs are converted to inclusive intervals
(`any` is `0..65535`; `neq`, `lt`, `gt` split or trim intervals).

## Requirements

- Python 3.9 or newer.
- No third-party packages. The package uses only the standard library
  (`argparse`, `dataclasses`, `difflib`, `ipaddress`, `json`, `pathlib`, `sys`,
  `typing`).
- Works on Linux, macOS and Windows; reads UTF-8 text files.

## Installation

From a checkout:

```sh
python -m pip install .
```

For development, use an editable install:

```sh
python -m pip install -e .
```

Or run without installing:

```sh
python -m iradiff --version
```

## Quick start

The repository ships four synthetic configs under `examples/`:
`clean.cfg` has no findings, `issues.cfg` triggers every finding code,
and `old.cfg` / `new.cfg` differ in prefix-list, ACL and route entries.

Check a clean config (exit 0):

```console
$ iradiff check examples/clean.cfg
no findings (1 prefix list, 4 ACLs, 3 static routes)
```

Inspect it in normalized form:

```console
$ iradiff inventory examples/clean.cfg
Config inventory: examples/clean.cfg
Lines: 14

Prefix lists: 1
- EDGE-IN (2 entries)
  - seq 10 permit 10.0.0.0/8 le 24 (line 2)
  - seq 20 deny 10.99.0.0/16 ge 24 le 32 (line 3)

ACLs: 4
- 10 (standard, 1 entry, line 10)
  - line 10: permit ip src 10.0.0.0/8 dst 0.0.0.0/0
- 101 (extended, 1 entry, line 11)
  - line 11: permit tcp src 0.0.0.0/0 dst 0.0.0.0/0 dport eq 22
- EDGE-IN (extended, 2 entries, line 4)
  - line 6: permit tcp src 0.0.0.0/0 dst 192.0.2.10/32 dport eq 443 log
  - line 7: deny ip src 0.0.0.0/0 dst 0.0.0.0/0
- MGMT (standard, 1 entry, line 8)
  - line 9: permit ip src 10.0.0.5/32 dst 0.0.0.0/0

Static routes: 3
- ip route 0.0.0.0/0 via 192.168.1.1 distance 1 (line 12)
- ip route 10.9.0.0/16 via 192.168.1.2 distance 10 name BACKUP (line 13)
- ip route 192.168.50.0/24 dev GigabitEthernet0/1 distance 1 (line 14)
```

Check the config with findings (exit 1):

```console
$ iradiff check examples/issues.cfg
examples/issues.cfg:3: warning prefix-list-duplicate: seq 20 duplicates seq 10 at line 2
examples/issues.cfg:4: warning prefix-list-shadowed: seq 30 is shadowed by seq 10 at line 2
examples/issues.cfg:7: warning acl-duplicate: entry duplicates entry at line 6
examples/issues.cfg:10: warning acl-shadowed: entry is shadowed by earlier entry at line 9
examples/issues.cfg:11: warning acl-empty: ACL 'EMPTY' has no entries
examples/issues.cfg:14: error parse-error: non-contiguous wildcard mask '255.255.255.0'
examples/issues.cfg:15: error parse-error: prefix length 33 is outside 0..32
examples/issues.cfg:16: error parse-error: expected an interface or next hop
examples/issues.cfg:18: warning route-duplicate: route duplicates earlier route at line 17
9 findings: 3 errors, 6 warnings
```

Print counts for a config:

```console
$ iradiff stats examples/old.cfg
Config stats: examples/old.cfg
Lines: 11
Prefix lists: 1 (2 entries)
ACLs: 2 (3 entries)
Static routes: 2
Findings: 0 (0 errors, 0 warnings)
```

Diff two configs (exit 1 because changes exist):

```console
$ iradiff diff examples/old.cfg examples/new.cfg
Config diff: examples/old.cfg -> examples/new.cfg

- prefix-list EDGE-IN: seq 20 deny 10.99.0.0/16 le 32
+ prefix-list EDGE-IN: seq 20 deny 10.98.0.0/16 le 32
+ acl EDGE-IN: permit tcp src 0.0.0.0/0 dst 192.0.2.11/32 dport eq 443 log
- acl LEGACY (standard)
- acl LEGACY: permit ip src 10.0.0.9/32 dst 0.0.0.0/0
+ acl MGMT (standard)
+ acl MGMT: permit ip src 10.0.0.5/32 dst 0.0.0.0/0
- ip route 10.9.0.0/16 via 192.168.1.2 distance 10 name BACKUP
+ ip route 10.8.0.0/16 via 192.168.1.2 distance 10 name BACKUP
+ ip route 192.168.50.0/24 dev GigabitEthernet0/1 distance 1

10 changes: 6 added, 4 removed
```

Diff identical configs (exit 0):

```console
$ iradiff diff examples/clean.cfg examples/clean.cfg
Config diff: examples/clean.cfg -> examples/clean.cfg

no changes (1 prefix list, 4 ACLs, 3 static routes)
```

Version:

```console
$ iradiff --version
iradiff 0.1.0
```

## CLI reference

```
iradiff [--version] [--json] COMMAND ...
```

| Command | Arguments | Exit codes | Output |
| --- | --- | --- | --- |
| `inventory` | `CONFIG` | 0 ok, 2 unreadable or unparseable | Canonical lists with line numbers |
| `check` | `CONFIG` | 0 clean, 1 findings, 2 unreadable | One line per finding plus summary |
| `diff` | `OLD NEW` | 0 no changes, 1 changes, 2 unreadable or unparseable | `+`/`-` lines plus summary |
| `stats` | `CONFIG` | 0 ok, 2 unreadable or unparseable | Counts of lines, entries, routes and findings |

Options:

- `--json` — emit JSON instead of text; accepted before or after the
  subcommand.
- `--version` — print `iradiff 0.1.0` and exit 0.
- `-h` / `--help` — usage text.

Errors:

- Usage errors, a missing command, an unreadable file, a directory, invalid
  UTF-8, and configs with parse errors (for `inventory`, `diff` and `stats`)
  exit 2 with empty stdout and `iradiff: <message>` on stderr.
- `inventory`, `diff` and `stats` report the first parse error as
  `iradiff: <path>:<line>: <message>`.
- `check` reports parse errors as findings and exits 1, so one pass shows
  everything wrong with a file.

## Finding codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `prefix-list-duplicate` | warning | A prefix-list entry has the same action and match range as an earlier entry in sequence order. |
| `prefix-list-shadowed` | warning | A prefix-list entry's prefix and length range are contained in an earlier entry (and it is not an exact duplicate). |
| `acl-duplicate` | warning | An ACL entry matches the same action, protocol, addresses and ports as an earlier entry in the same ACL; `log` is ignored. |
| `acl-shadowed` | warning | An ACL entry's match space is contained in an earlier entry of the same ACL. |
| `acl-empty` | warning | A named or classic ACL has no entries (for example an empty block or only `remark` lines). |
| `route-duplicate` | warning | A route repeats an earlier route's network, next hop, interface and distance; `name` is ignored. |
| `parse-error` | error | A recognized line could not be parsed; the message explains why. |

Findings are sorted by `(line, code, message)` and the summary line counts
findings, errors and warnings.

## JSON output

Every command accepts `--json` and emits a stable-key-order object. For
example:

```json
{
  "tool": "iradiff",
  "version": "0.1.0",
  "command": "check",
  "config": "examples/clean.cfg",
  "findings": [],
  "summary": {
    "errors": 0,
    "warnings": 0,
    "total": 0
  }
}
```

`inventory` returns `prefix_lists` (name, line, entries with seq, action,
prefix, ge, le, line), `acls` (name, kind, line, entries with line, action,
protocol, source, source_port, destination, destination_port, log, text) and
`routes` (line, prefix, next_hop, interface, distance, name).
`diff` returns `old`, `new`, `changes` (kind, list, entry) and
`summary` (added, removed, total). `stats` returns line, prefix-list, ACL,
route and finding counts.

## Supported syntax

- Comments: lines whose first non-space character is `!`.
- Prefix-lists: `ip prefix-list NAME [seq N] permit|deny PREFIX [ge N] [le N]`
  and the short `prefix-list NAME ...` form. Sequence numbers default to
  `max + 5`; `ge`/`le` must be at least the prefix length; `ge <= le`.
- Named ACLs: `ip access-list standard|extended NAME` followed by
  `remark TEXT` and `permit|deny ...` entries. The block ends at `!`, a new
  top-level command, or an unindented unknown line; an indented unknown line
  inside the block is a parse error.
- Standard ACL entries: `permit|deny any|host A|A WILDCARD [log|log-input]`.
- Extended ACL entries:
  `permit|deny tcp|udp|icmp|ip SRC [PORT] DST [PORT] [log|log-input]` where an
  address is `any`, `host A` or `A WILDCARD`, and `PORT` is
  `eq|neq|lt|gt P` or `range P1 P2`. `ip` and `icmp` do not accept ports.
- Classic ACLs: `access-list N permit|deny ...` with standard numbers
  1–99 and 1300–1999, and extended numbers 100–199 and 2000–2699.
- Static routes: `ip route A.B.C.D MASK|/LEN|A.B.C.D/LEN [iface] [nexthop]
  [distance N] [name X] [permanent] [track N] [tag N]`.
- Wildcards and netmasks must be contiguous; host bits are masked to the
  network address.
- All commands and keywords are case-insensitive; names keep their case.

## Security notes

- Read-only and offline: `iradiff` reads the files named on the command line
  and writes only to stdout and stderr. It opens no sockets, starts no
  subprocesses and modifies nothing.
- Configs are treated as data. Very long lines, unusual whitespace and invalid
  UTF-8 fail cleanly with exit 2 rather than exceptions.
- The tool never logs credentials; configs may contain secrets (keys, SNMP
  communities), so review output before pasting it into an issue.

## Limitations

- This is a static analyzer for a documented syntax subset, not a full Cisco
  IOS or IOS-XE parser. Features outside the subset (route-maps, objects,
  object-groups, NAT, IPv6, `time-range`, `established`, `reflect`, fragments)
  are ignored or reported as parse errors on recognized lines.
- The parser is line-oriented and does not track interface or router
  sub-modes; an indented top-level command such as `ip route` is still parsed,
  and ACL blocks are closed by `!` or the next top-level command even when
  indented.
- Shadowing is computed pairwise in the same list or ACL only; it does not
  follow `deny`/`permit` semantics across unrelated ACLs, route maps or
  interface bindings.
- Prefix-list range modeling follows IOS: a bare prefix matches only its own
  length, `ge` alone matches up to 32, `le` alone starts at the prefix length,
  and both `ge` and `le` bound the range.
- Route diffs use canonical route text, so duplicate routes collapse and
  `permanent`, `track` and `tag` attributes are not part of the comparison.
- The tool is not affiliated with or endorsed by Cisco Systems.

## Development

Run the test suite with the standard library only:

```sh
python -m unittest discover -s tests -t . -v
```

The checked-in test suite has 284 tests.

Other checks:

```sh
python tools/make_demo.py --check      # example configs are up to date
python scripts/check_readme.py         # README console blocks match real output
ruff check . && ruff format --check .  # lint and formatting (ruff 0.17.7)
```

Regenerate the examples after editing `tools/make_demo.py`:

```sh
python tools/make_demo.py
```

CI runs the suite on Python 3.9, 3.11, 3.13 and 3.14, plus docs and lint jobs.

## License

MIT. See [LICENSE](LICENSE).
