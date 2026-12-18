"""Parser for a deterministic subset of Cisco IOS-style configuration text."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import List, Optional, Tuple

from iradiff.errors import InputError
from iradiff.model import (
    ANY_NETWORK,
    Acl,
    AclEntry,
    Config,
    ParseError,
    PortSpec,
    PrefixList,
    PrefixListEntry,
    Route,
)

PORT_NAMES = {
    "www": 80,
    "https": 443,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "ntp": 123,
    "snmp": 161,
    "syslog": 514,
    "isakmp": 500,
}

PORT_OPS = ("eq", "neq", "lt", "gt", "range")
PROTOCOLS = ("ip", "tcp", "udp", "icmp")
MAX_SEQ = 4294967294
TOP_LEVEL_KEYWORDS = ("prefix-list", "access-list", "ip")


def _parse_ipv4(token: str, what: str) -> IPv4Address:
    try:
        return IPv4Address(token)
    except ValueError:
        raise ValueError("invalid IPv4 {} '{}'".format(what, token)) from None


def _wildcard_to_network(address: IPv4Address, wildcard: IPv4Address) -> IPv4Network:
    bits = int(wildcard)
    if bits & (bits + 1):
        raise ValueError("non-contiguous wildcard mask '{}'".format(wildcard))
    length = 32 - bin(bits).count("1")
    network = int(address) & (~bits & 0xFFFFFFFF)
    return IPv4Network((network, length))


def parse_address(tokens: List[str], index: int) -> Tuple[IPv4Network, int]:
    if index >= len(tokens):
        raise ValueError("expected an address")
    token = tokens[index]
    low = token.lower()
    if low == "any":
        return ANY_NETWORK, index + 1
    if low == "host":
        if index + 1 >= len(tokens):
            raise ValueError("'host' requires an IPv4 address")
        address = _parse_ipv4(tokens[index + 1], "address")
        return IPv4Network((int(address), 32)), index + 2
    address = _parse_ipv4(token, "address")
    if index + 1 >= len(tokens):
        raise ValueError("expected a wildcard mask after '{}'".format(token))
    wildcard = _parse_ipv4(tokens[index + 1], "wildcard mask")
    return _wildcard_to_network(address, wildcard), index + 2


def _port_value(token: str) -> int:
    low = token.lower()
    if low in PORT_NAMES:
        return PORT_NAMES[low]
    if not token.isdigit():
        raise ValueError("invalid port '{}'".format(token))
    port = int(token)
    if port > 65535:
        raise ValueError("port {} is outside 0..65535".format(port))
    return port


def parse_port(tokens: List[str], index: int) -> Tuple[Optional[PortSpec], int]:
    if index >= len(tokens) or tokens[index].lower() not in PORT_OPS:
        return None, index
    operator = tokens[index].lower()
    if operator == "range":
        if index + 2 >= len(tokens):
            raise ValueError("range requires two ports")
        low = _port_value(tokens[index + 1])
        high = _port_value(tokens[index + 2])
        if low > high:
            raise ValueError("port range {} {} is reversed".format(low, high))
        return PortSpec("range", (low, high)), index + 3
    if index + 1 >= len(tokens):
        raise ValueError("{} requires a port".format(operator))
    port = _port_value(tokens[index + 1])
    return PortSpec(operator, (port,)), index + 2


def parse_acl_entry(tokens: List[str], kind: str, line: int) -> AclEntry:
    if not tokens:
        raise ValueError("empty ACL entry")
    action = tokens[0].lower()
    if action not in ("permit", "deny"):
        raise ValueError("expected 'permit' or 'deny', got '{}'".format(tokens[0]))
    rest = tokens[1:]
    if kind == "standard":
        source, index = parse_address(rest, 0)
        log = False
        if index < len(rest):
            if rest[index].lower() in ("log", "log-input"):
                log = True
                index += 1
            if index < len(rest):
                raise ValueError("unexpected token '{}'".format(rest[index]))
        return AclEntry(action, "ip", source, ANY_NETWORK, None, None, log, line)
    if not rest:
        raise ValueError("expected a protocol")
    protocol = rest[0].lower()
    if protocol not in PROTOCOLS:
        raise ValueError("unsupported protocol '{}'".format(rest[0]))
    index = 1
    source, index = parse_address(rest, index)
    source_port, index = parse_port(rest, index)
    destination, index = parse_address(rest, index)
    destination_port, index = parse_port(rest, index)
    if protocol in ("ip", "icmp") and (source_port is not None or destination_port is not None):
        raise ValueError("protocol {} does not take port specifiers".format(protocol))
    log = False
    if index < len(rest):
        if rest[index].lower() in ("log", "log-input"):
            log = True
            index += 1
        if index < len(rest):
            raise ValueError("unexpected token '{}'".format(rest[index]))
    return AclEntry(action, protocol, source, destination, source_port, destination_port, log, line)


def _parse_prefix_list(
    tokens: List[str],
) -> Tuple[str, Optional[int], str, IPv4Network, Optional[int], Optional[int]]:
    if not tokens:
        raise ValueError("expected a prefix-list name")
    name = tokens[0]
    rest = tokens[1:]
    seq: Optional[int] = None
    if rest and rest[0].lower() == "seq":
        if len(rest) < 2:
            raise ValueError("'seq' requires a sequence number")
        seq_text = rest[1]
        if not seq_text.isdigit():
            raise ValueError("invalid sequence number '{}'".format(seq_text))
        seq = int(seq_text)
        if seq < 1 or seq > MAX_SEQ:
            raise ValueError("sequence number {} is outside 1..{}".format(seq, MAX_SEQ))
        rest = rest[2:]
    if not rest:
        raise ValueError("expected 'permit' or 'deny'")
    action = rest[0].lower()
    if action not in ("permit", "deny"):
        raise ValueError("expected 'permit' or 'deny', got '{}'".format(rest[0]))
    rest = rest[1:]
    if not rest:
        raise ValueError("expected a prefix")
    prefix_text = rest[0]
    if "/" not in prefix_text:
        raise ValueError("prefix '{}' is missing /length".format(prefix_text))
    address_text, _, length_text = prefix_text.partition("/")
    address = _parse_ipv4(address_text, "prefix address")
    if not length_text.isdigit():
        raise ValueError("invalid prefix length '{}'".format(length_text))
    length = int(length_text)
    if length > 32:
        raise ValueError("prefix length {} is outside 0..32".format(length))
    network = IPv4Network((int(address), length), strict=False)
    rest = rest[1:]
    ge: Optional[int] = None
    le: Optional[int] = None
    while rest:
        key = rest[0].lower()
        if key not in ("ge", "le"):
            raise ValueError("unexpected token '{}'".format(rest[0]))
        if len(rest) < 2:
            raise ValueError("{} requires a value".format(key))
        raw = rest[1]
        if not raw.isdigit():
            raise ValueError("invalid {} value '{}'".format(key, raw))
        value = int(raw)
        if value > 32:
            raise ValueError("{} {} is outside 0..32".format(key, value))
        if key == "ge":
            if ge is not None:
                raise ValueError("duplicate ge")
            ge = value
        else:
            if le is not None:
                raise ValueError("duplicate le")
            le = value
        rest = rest[2:]
    if ge is not None and ge < length:
        raise ValueError("ge {} is below prefix length {}".format(ge, length))
    if le is not None and le < length:
        raise ValueError("le {} is below prefix length {}".format(le, length))
    if ge is not None and le is not None and ge > le:
        raise ValueError("ge {} is greater than le {}".format(ge, le))
    return name, seq, action, network, ge, le


def _looks_ipv4(token: str) -> bool:
    try:
        IPv4Address(token)
    except ValueError:
        return False
    return True


def _mask_length(token: str) -> int:
    if token.startswith("/"):
        digits = token[1:]
        if not digits.isdigit():
            raise ValueError("invalid route mask '{}'".format(token))
        length = int(digits)
        if length > 32:
            raise ValueError("route mask length {} is outside 0..32".format(length))
        return length
    mask = _parse_ipv4(token, "netmask")
    bits = int(mask)
    wildcard = 0xFFFFFFFF ^ bits
    if wildcard & (wildcard + 1):
        raise ValueError("non-contiguous netmask '{}'".format(token))
    return 32 - bin(wildcard).count("1")


def parse_route(tokens: List[str], line: int) -> Route:
    if len(tokens) < 2:
        raise ValueError("expected destination, mask and next hop")
    destination = tokens[0]
    if "/" in destination:
        try:
            network = IPv4Network(destination, strict=False)
        except ValueError:
            raise ValueError("invalid route destination '{}'".format(destination)) from None
        index = 1
    else:
        address = _parse_ipv4(destination, "route destination")
        length = _mask_length(tokens[1])
        network = IPv4Network((int(address), length), strict=False)
        index = 2
    rest = tokens[index:]
    next_hop: Optional[IPv4Address] = None
    interface: Optional[str] = None
    if rest:
        first = rest[0]
        if _looks_ipv4(first):
            next_hop = _parse_ipv4(first, "next hop")
            rest = rest[1:]
        elif first.isdigit() or first.lower() in ("name", "permanent", "track", "tag"):
            raise ValueError("expected an interface or next hop")
        else:
            interface = first
            rest = rest[1:]
            if rest and _looks_ipv4(rest[0]):
                next_hop = _parse_ipv4(rest[0], "next hop")
                rest = rest[1:]
    if next_hop is None and interface is None:
        raise ValueError("expected an interface or next hop")
    distance = 1
    distance_seen = False
    name: Optional[str] = None
    while rest:
        token = rest[0]
        low = token.lower()
        if low == "name":
            if len(rest) < 2:
                raise ValueError("'name' requires a value")
            if name is not None:
                raise ValueError("duplicate route name")
            name = rest[1]
            rest = rest[2:]
        elif low == "permanent":
            rest = rest[1:]
        elif low in ("track", "tag"):
            if len(rest) < 2 or not rest[1].isdigit():
                raise ValueError("{} requires a number".format(low))
            value = int(rest[1])
            if value < 1 or value > 4294967295:
                raise ValueError("{} value {} is outside 1..4294967295".format(low, value))
            rest = rest[2:]
        elif token.isdigit():
            if distance_seen:
                raise ValueError("duplicate route distance")
            value = int(token)
            if value < 1 or value > 255:
                raise ValueError("route distance {} is outside 1..255".format(value))
            distance = value
            distance_seen = True
            rest = rest[1:]
        else:
            raise ValueError("unexpected token '{}'".format(token))
    return Route(network, next_hop, interface, distance, name, line)


def _classic_acl_kind(number: int) -> Optional[str]:
    if 1 <= number <= 99 or 1300 <= number <= 1999:
        return "standard"
    if 100 <= number <= 199 or 2000 <= number <= 2699:
        return "extended"
    return None


def parse_config_text(text: str, path: str) -> Config:
    lines = text.splitlines()
    config = Config(path=path, lines=len(lines))
    prefix_lists = {}
    acls = {}
    current_acl: Optional[Acl] = None

    def add_error(number: int, message: str) -> None:
        config.errors.append(ParseError(number, message))

    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("!"):
            current_acl = None
            continue
        tokens = stripped.split()
        first = tokens[0].lower()
        indented = raw[0].isspace()
        if current_acl is not None:
            if first == "remark":
                continue
            if first in ("permit", "deny"):
                try:
                    entry = parse_acl_entry(tokens, current_acl.kind, number)
                except ValueError as exc:
                    add_error(number, str(exc))
                else:
                    current_acl.entries.append(entry)
                continue
            if indented and first not in TOP_LEVEL_KEYWORDS:
                add_error(number, "unexpected line inside ACL '{}'".format(current_acl.name))
                continue
            current_acl = None

        if first in ("permit", "deny"):
            add_error(number, "ACL entry outside an access-list block")
            continue
        if first == "prefix-list" or (
            first == "ip" and len(tokens) >= 2 and tokens[1].lower() == "prefix-list"
        ):
            rest = tokens[1:] if first == "prefix-list" else tokens[2:]
            try:
                name, seq, action, network, ge, le = _parse_prefix_list(rest)
            except ValueError as exc:
                add_error(number, str(exc))
                continue
            prefix_list = prefix_lists.get(name)
            if prefix_list is None:
                prefix_list = PrefixList(name, number)
                prefix_lists[name] = prefix_list
                config.prefix_lists.append(prefix_list)
            if seq is None:
                seq = max((entry.seq for entry in prefix_list.entries), default=0) + 5
            duplicate = next((entry for entry in prefix_list.entries if entry.seq == seq), None)
            if duplicate is not None:
                add_error(
                    number,
                    "duplicate sequence number {} in prefix-list '{}' (first at line {})".format(
                        seq, name, duplicate.line
                    ),
                )
                continue
            prefix_list.entries.append(PrefixListEntry(name, seq, action, network, ge, le, number))
            continue
        if first == "ip" and len(tokens) >= 2 and tokens[1].lower() == "access-list":
            if len(tokens) != 4:
                add_error(number, "expected: ip access-list standard|extended NAME")
                continue
            kind = tokens[2].lower()
            if kind not in ("standard", "extended"):
                add_error(number, "expected 'standard' or 'extended' ACL type")
                continue
            name = tokens[3]
            if name in acls:
                add_error(
                    number, "ACL '{}' is already defined at line {}".format(name, acls[name].line)
                )
                continue
            acl = Acl(name, kind, number, True)
            acls[name] = acl
            config.acls.append(acl)
            current_acl = acl
            continue
        if first == "access-list":
            if len(tokens) < 2 or not tokens[1].isdigit():
                add_error(number, "expected a numeric ACL number")
                continue
            acl_number = int(tokens[1])
            kind = _classic_acl_kind(acl_number)
            if kind is None:
                add_error(number, "invalid ACL number {}".format(acl_number))
                continue
            name = str(acl_number)
            acl = acls.get(name)
            if acl is not None and acl.named:
                add_error(number, "ACL '{}' is already defined at line {}".format(name, acl.line))
                continue
            if acl is None:
                acl = Acl(name, kind, number, False)
                acls[name] = acl
                config.acls.append(acl)
            try:
                entry = parse_acl_entry(tokens[2:], kind, number)
            except ValueError as exc:
                add_error(number, str(exc))
                continue
            acl.entries.append(entry)
            continue
        if first == "ip" and len(tokens) >= 2 and tokens[1].lower() == "route":
            try:
                route = parse_route(tokens[2:], number)
            except ValueError as exc:
                add_error(number, str(exc))
                continue
            config.routes.append(route)
            continue
    return config


def parse_config(path: str) -> Config:
    file_path = Path(path)
    if not file_path.exists():
        raise InputError("cannot read {}: no such file".format(path))
    if file_path.is_dir():
        raise InputError("{} is a directory, expected a config file".format(path))
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("{} is not valid UTF-8".format(path)) from None
    return parse_config_text(text, path)
