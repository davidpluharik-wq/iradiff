#!/usr/bin/env python3
"""Generate the deterministic iradiff example configs.

Usage:
    python tools/make_demo.py           # write examples/
    python tools/make_demo.py --check   # verify examples/ without writing

All configs are synthetic and embedded below, so regenerating the examples
never needs network devices or external tools and produces identical bytes.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

FILES: Dict[str, str] = {
    "clean.cfg": (
        "! clean router snippet: no findings\n"
        "ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n"
        "ip prefix-list EDGE-IN seq 20 deny 10.99.0.0/16 ge 24 le 32\n"
        "ip access-list extended EDGE-IN\n"
        " remark allow HTTPS to the application host\n"
        " permit tcp any host 192.0.2.10 eq https log\n"
        " deny ip any any\n"
        "ip access-list standard MGMT\n"
        " permit host 10.0.0.5\n"
        "access-list 10 permit 10.0.0.0 0.255.255.255\n"
        "access-list 101 permit tcp any any eq 22\n"
        "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
        "ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1\n"
    ),
    "issues.cfg": (
        "! router snippet with every iradiff finding code\n"
        "ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n"
        "ip prefix-list EDGE-IN seq 20 permit 10.0.0.0/8 le 24\n"
        "ip prefix-list EDGE-IN seq 30 permit 10.1.0.0/16 le 20\n"
        "ip access-list extended EDGE-IN\n"
        " permit tcp any host 192.0.2.10 eq https log\n"
        " permit tcp any host 192.0.2.10 eq https log\n"
        " deny tcp any any eq 23\n"
        " permit ip any any\n"
        " deny ip any any\n"
        "ip access-list extended EMPTY\n"
        "!\n"
        "access-list 10 permit host 10.0.0.5\n"
        "access-list 10 permit 10.0.0.1 255.255.255.0\n"
        "ip prefix-list BAD seq 10 permit 10.0.0.0/33\n"
        "ip route 10.77.0.0 255.255.0.0\n"
        "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
        "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name OTHER\n"
    ),
    "old.cfg": (
        "! baseline router config for diffing\n"
        "ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n"
        "ip prefix-list EDGE-IN seq 20 deny 10.99.0.0/16 le 32\n"
        "ip access-list extended EDGE-IN\n"
        " remark web egress\n"
        " permit tcp any host 192.0.2.10 eq https log\n"
        " deny ip any any\n"
        "ip access-list standard LEGACY\n"
        " permit host 10.0.0.9\n"
        "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        "ip route 10.9.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
    ),
    "new.cfg": (
        "! updated router config for diffing\n"
        "ip prefix-list EDGE-IN seq 10 permit 10.0.0.0/8 le 24\n"
        "ip prefix-list EDGE-IN seq 20 deny 10.98.0.0/16 le 32\n"
        "ip access-list extended EDGE-IN\n"
        " remark web egress\n"
        " permit tcp any host 192.0.2.10 eq https log\n"
        " permit tcp any host 192.0.2.11 eq https log\n"
        " deny ip any any\n"
        "ip access-list standard MGMT\n"
        " permit host 10.0.0.5\n"
        "ip route 0.0.0.0 0.0.0.0 192.168.1.1\n"
        "ip route 10.8.0.0 255.255.0.0 192.168.1.2 10 name BACKUP\n"
        "ip route 192.168.50.0 255.255.255.0 GigabitEthernet0/1\n"
    ),
}


def files() -> Dict[str, str]:
    return dict(FILES)


def main(argv: object = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the iradiff example configs.")
    parser.add_argument(
        "--out", default=str(DEFAULT_OUT), help="output directory (default: examples/)"
    )
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args(argv)
    out = Path(args.out)
    expected = files()
    if args.check:
        stale = []
        for name in sorted(expected):
            path = out / name
            if not path.is_file() or path.read_text(encoding="utf-8") != expected[name]:
                stale.append(name)
        for path in sorted(out.rglob("*")) if out.is_dir() else []:
            if path.is_file():
                rel = path.relative_to(out).as_posix()
                if rel not in expected:
                    stale.append(rel)
        if stale:
            sys.stdout.write("examples/ is out of date: {}\n".format(", ".join(sorted(stale))))
            return 1
        sys.stdout.write("examples/ is up to date ({} files)\n".format(len(expected)))
        return 0
    for name, content in expected.items():
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    sys.stdout.write("wrote {} files to {}\n".format(len(expected), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
