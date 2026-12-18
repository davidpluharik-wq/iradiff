"""Data model for parsed router configs, findings and diffs."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import List, Optional, Tuple

ANY_NETWORK = IPv4Network("0.0.0.0/0")
ALL_PORTS = [(0, 65535)]


@dataclass(frozen=True)
class PortSpec:
    operator: str
    values: Tuple[int, ...]

    def text(self) -> str:
        if self.operator == "range":
            return "range {} {}".format(self.values[0], self.values[1])
        return "{} {}".format(self.operator, self.values[0])

    def intervals(self) -> List[Tuple[int, int]]:
        if self.operator == "eq":
            port = self.values[0]
            return [(port, port)]
        if self.operator == "neq":
            port = self.values[0]
            result: List[Tuple[int, int]] = []
            if port > 0:
                result.append((0, port - 1))
            if port < 65535:
                result.append((port + 1, 65535))
            return result
        if self.operator == "lt":
            port = self.values[0]
            return [(0, port - 1)] if port > 0 else []
        if self.operator == "gt":
            port = self.values[0]
            return [(port + 1, 65535)] if port < 65535 else []
        return [(self.values[0], self.values[1])]


def port_intervals(spec: Optional[PortSpec]) -> List[Tuple[int, int]]:
    if spec is None:
        return ALL_PORTS
    return spec.intervals()


def intervals_contain(outer: List[Tuple[int, int]], inner: List[Tuple[int, int]]) -> bool:
    for low, high in inner:
        if not any(start <= low and high <= end for start, end in outer):
            return False
    return True


@dataclass(frozen=True)
class PrefixListEntry:
    list_name: str
    seq: int
    action: str
    network: IPv4Network
    ge: Optional[int]
    le: Optional[int]
    line: int

    @property
    def low(self) -> int:
        return self.ge if self.ge is not None else self.network.prefixlen

    @property
    def high(self) -> int:
        if self.le is not None:
            return self.le
        if self.ge is not None:
            return 32
        return self.network.prefixlen

    def same_match(self, other: "PrefixListEntry") -> bool:
        return self.network == other.network and self.low == other.low and self.high == other.high

    def contains(self, other: "PrefixListEntry") -> bool:
        return (
            other.network.subnet_of(self.network)
            and self.low <= other.low
            and other.high <= self.high
        )

    def text(self) -> str:
        suffix = ""
        if self.ge is not None and self.le is not None:
            suffix = " ge {} le {}".format(self.ge, self.le)
        elif self.ge is not None:
            suffix = " ge {}".format(self.ge)
        elif self.le is not None:
            suffix = " le {}".format(self.le)
        return "seq {} {} {}{}".format(self.seq, self.action, self.network.with_prefixlen, suffix)


@dataclass(frozen=True)
class AclEntry:
    action: str
    protocol: str
    source: IPv4Network
    destination: IPv4Network
    source_port: Optional[PortSpec]
    destination_port: Optional[PortSpec]
    log: bool
    line: int

    def text(self) -> str:
        parts = [
            self.action,
            self.protocol,
            "src",
            self.source.with_prefixlen,
            "dst",
            self.destination.with_prefixlen,
        ]
        if self.source_port is not None:
            parts.extend(["sport", self.source_port.text()])
        if self.destination_port is not None:
            parts.extend(["dport", self.destination_port.text()])
        if self.log:
            parts.append("log")
        return " ".join(parts)

    def match_key(self) -> Tuple[object, ...]:
        return (
            self.action,
            self.protocol,
            self.source,
            self.destination,
            self.source_port,
            self.destination_port,
        )

    def covers(self, other: "AclEntry") -> bool:
        if self.protocol != "ip" and self.protocol != other.protocol:
            return False
        if not other.source.subnet_of(self.source):
            return False
        if not other.destination.subnet_of(self.destination):
            return False
        if not intervals_contain(
            port_intervals(self.source_port), port_intervals(other.source_port)
        ):
            return False
        return intervals_contain(
            port_intervals(self.destination_port), port_intervals(other.destination_port)
        )


@dataclass
class PrefixList:
    name: str
    line: int
    entries: List[PrefixListEntry] = field(default_factory=list)

    def sorted_entries(self) -> List[PrefixListEntry]:
        return sorted(self.entries, key=lambda entry: (entry.seq, entry.line))


@dataclass
class Acl:
    name: str
    kind: str
    line: int
    named: bool
    entries: List[AclEntry] = field(default_factory=list)


@dataclass(frozen=True)
class Route:
    network: IPv4Network
    next_hop: Optional[IPv4Address]
    interface: Optional[str]
    distance: int
    name: Optional[str]
    line: int

    def text(self) -> str:
        parts = ["ip route", self.network.with_prefixlen]
        if self.interface is not None:
            parts.extend(["dev", self.interface])
        if self.next_hop is not None:
            parts.extend(["via", str(self.next_hop)])
        parts.extend(["distance", str(self.distance)])
        if self.name is not None:
            parts.extend(["name", self.name])
        return " ".join(parts)

    def identity(self) -> Tuple[object, ...]:
        return (self.network, self.next_hop, self.interface, self.distance, self.name)

    def duplicate_key(self) -> Tuple[object, ...]:
        return (self.network, self.next_hop, self.interface, self.distance)


@dataclass(frozen=True)
class ParseError:
    line: int
    message: str


@dataclass
class Config:
    path: str
    lines: int
    prefix_lists: List[PrefixList] = field(default_factory=list)
    acls: List[Acl] = field(default_factory=list)
    routes: List[Route] = field(default_factory=list)
    errors: List[ParseError] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    line: int
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class Change:
    kind: str
    list_name: Optional[str]
    entry: str

    @property
    def added(self) -> bool:
        return self.kind.endswith("-added")


@dataclass(frozen=True)
class Diff:
    old_path: str
    new_path: str
    changes: List[Change]
    old_config: Config
    new_config: Config
