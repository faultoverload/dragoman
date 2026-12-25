#!/usr/bin/env python3
"""Build the EdgeOS test fixtures from the captured EdgeRouter output.

    python3 tools/build-edgeos-fixtures.py [--out DIR] [--captures DIR]

The captures are the redacted `show` output of an EdgeRouter Lite 3-Port on EdgeOS v3.0.1, taken on
2026-12-24 by the orchestrator over SSH with read-only commands (redacted/README.md). This script copies
the ones the backend reads into tests/fixtures/edgeos/, masking the client MAC addresses on the way.

The MAC masking keeps the first three octets and replaces the last three with a number derived from the
original address, so the same client has the same fake MAC in every file and the tests stay stable. The
router's own MACs (the first three octets of its addresses) are left alone: they identify the device, not a
client. The public IPv4 addresses are already redacted in the captures (<PUBLIC-IP>).

Run it only when the captures change; the fixtures in the repository are what the tests use.
"""

import argparse
import hashlib
import os
import re
import sys

MAC = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)

# The captures the backend reads, and the name each gets in the fixtures.
FILES = {
    "show-version.txt": "show-version.txt",
    "show-system-uptime.txt": "show-system-uptime.txt",
    "show-system-memory.txt": "show-system-memory.txt",
    "show-hardware-cpu.txt": "show-hardware-cpu.txt",
    "show-interfaces.txt": "show-interfaces.txt",
    "show-interfaces-detail.txt": "show-interfaces-detail.txt",
    "show-interfaces-ethernet-eth0-physical.txt": "show-interfaces-ethernet-eth0-physical.txt",
    "show-interfaces-ethernet-eth1-physical.txt": "show-interfaces-ethernet-eth1-physical.txt",
    "show-interfaces-ethernet-eth2-physical.txt": "show-interfaces-ethernet-eth2-physical.txt",
    "show-arp.txt": "show-arp.txt",
    "show-dhcp-leases.txt": "show-dhcp-leases.txt",
    "show-dhcp-statistics.txt": "show-dhcp-statistics.txt",
    "show-ip-route.txt": "show-ip-route.txt",
    "show-ubnt-offload.txt": "show-ubnt-offload.txt",
    "show-configuration.txt": "show-configuration.txt",
    "ip-d-link.txt": "ip-d-link.txt",
    "proc-net-dev.txt": "proc-net-dev.txt",
    "meminfo.txt": "proc-meminfo.txt",
    "loadavg.txt": "loadavg.txt",
    "cpuinfo.txt": "proc-cpuinfo.txt",
    "thermal.txt": "thermal.txt",
}

# The router's own MAC addresses: the first three octets of eth0, eth1 and eth2. These identify the device
# and are left alone; every other MAC is a client's and is masked.
ROUTER_PREFIXES = ("80:2a:a8:4f:74",)


def fake_mac(mac, seen):
    """A stable fake MAC for a client's address: the first three octets kept, the last three replaced by a
    number derived from the original address, so the same client has the same fake MAC in every file."""
    low = mac.lower()
    if low.startswith(ROUTER_PREFIXES):
        return mac
    if low not in seen:
        digest = hashlib.sha256(low.encode()).hexdigest()
        tail = f"{int(digest[:8], 16) % 0x1000000:06x}"
        octets = low.split(":")
        seen[low] = ":".join(octets[:3]) + ":" + ":".join(
            f"{int(tail[i:i + 2], 16):02x}" for i in (0, 2, 4))
    return seen[low]


def mask(text, seen):
    """The text with every client MAC address replaced."""
    return MAC.sub(lambda m: fake_mac(m.group(0), seen), text)


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", default="/path/to/dragoman-captures/2026-12-24/"
                                               "redacted/edgerouter")
    parser.add_argument("--out", default=os.path.join(here, "tests", "fixtures", "edgeos"))
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    seen = {}
    for src, name in FILES.items():
        path = os.path.join(args.captures, src)
        if not os.path.exists(path):
            print(f"missing capture: {path}", file=sys.stderr)
            return 1
        with open(path) as fh:
            text = fh.read()
        with open(os.path.join(args.out, name), "w") as fh:
            fh.write(mask(text, seen))
    print(f"wrote {len(FILES)} fixtures to {args.out}; {len(seen)} client MACs masked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
