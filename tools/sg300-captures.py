#!/usr/bin/env python3
"""Turn the real SG300 captures into test fixtures, with the client MAC addresses masked.

The captures are read-only `show` output taken from a Cisco SG300-10PP on 2026-12-24. They hold the MAC
addresses of the clients on the house network, which must not go into a public repository. The first three
octets are kept (they say who makes the adapter); the last three are replaced by a hash of the original,
so the same client has the same fake address in every fixture and the tests stay stable.

    python3 tools/sg300-captures.py --check      # the fixtures are what the script would write
    python3 tools/sg300-captures.py              # write them

The source is the capture directory given with --src (the default is the one the orchestrator used). The
script never writes outside the repository.
"""

import argparse
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "sg300")
DEFAULT_SRC = "/path/to/dragoman-captures/2026-12-24/redacted/sg300"

# The capture's file name (without the .txt) -> the fixture's name. The captures are named after the command
# with dashes; the fixtures use the names the emulator and the tests use.
NAMES = {
    "show-interfaces-status": "interfaces-status",
    "show-interfaces-configuration": "interfaces-configuration",
    "show-interfaces-counters": "interfaces-counters",
    "show-interfaces-counters-gigabitethernet-2": "interfaces-counters-gi2",
    "show-interfaces-switchport-gi1": "interfaces-switchport-gi1",
    "show-interfaces-switchport-gi2": "interfaces-switchport-gi2",
    "show-interfaces-switchport-gi10": "interfaces-switchport-gi10",
    "show-interfaces-port-channel": "interfaces-port-channel",
    "show-vlan": "vlan",
    "show-power-inline": "power-inline",
    "show-power-inline-gigabitethernet-2": "power-inline-gi2",
    "show-mac-address-table": "mac-address-table",
    "show-cdp-neighbors": "cdp-neighbors",
    "show-lldp-neighbors": "lldp-neighbors",
    "show-lldp-neighbors-detail": "lldp-neighbors-detail",
    "show-memory-statistics": "memory-statistics",
    "show-system": "system",
    "show-version": "version",
    "show-inventory": "inventory",
    "show-cpu-utilization": "cpu-utilization",
    "show-clock": "clock",
    "show-spanning-tree": "spanning-tree",
    "show-spanning-tree-detail": "spanning-tree-detail",
    "show-errdisable-interfaces": "errdisable-interfaces",
    "show-storm-control": "storm-control",
    "show-port-security": "port-security",
    "show-ip-interface": "ip-interface",
    "show-ip-route": "ip-route",
    "show-snmp": "snmp",
    "show-bridge-multicast-address-table": "bridge-multicast-address-table",
    "show-logging": "logging",
    "show-running-config": "running-config",
}

# The switch's own MAC (the system MAC address). It identifies the device and not a client, so it is kept:
# it is the address the inform is sent from.
KEEP = {"00:e1:6d:a0:05:c0"}

MAC = re.compile(r"\b([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5})\b")
# Anything that could be a secret. The captures are already redacted, but the check is cheap and the fork is
# public (RULES.md, safety rule 3). A line that names a secret ("no passwords complexity enable") is not one:
# only a line that carries a value after the name is looked at.
SECRET = re.compile(r"(password|secret|community|token|private[ -]key|ssh-rsa AAAA)", re.I)
# The SNMP community and the passwords were already replaced; these are the marks the redaction left.
REDACTED = re.compile(r"<REDACTED>|<SERIAL>|<PUBLIC-IP>")
# A line that only names a secret: "no passwords complexity enable", "username hermes password <REDACTED>".
NAMES_ONLY = re.compile(r"^(no\s+)?(passwords?|secret|community|token)s?\b\s*\w*(\s+(complexity|enable|length))?$",
                        re.I)
# A table heading that names a secret: "Community-String    Community-Access    View name    IP address    Mask".
HEADING_ONLY = re.compile(r"^[\w -]{0,40}\b(community|token|secret|password)s?[\w -]*$", re.I)


def mask(mac, table):
    """The masked form of a MAC address: the first three octets, then a hash of the whole address."""
    low = mac.lower()
    if low in KEEP:
        return low
    if low not in table:
        digest = hashlib.sha256(low.encode()).hexdigest()
        table[low] = ":".join(low.split(":")[:3]) + ":" + ":".join(digest[i:i + 2] for i in range(0, 6, 2))
    return table[low]


def mask_text(text, table):
    """The text with every MAC address replaced by its masked form."""
    return MAC.sub(lambda m: mask(m.group(1), table), text)


def check_secrets(name, text):
    """The lines of the text that still carry a secret value, if any.

    A line that only names a secret ("no passwords complexity enable") or is a table heading that names one
    ("Community-String   Community-Access   View name") is not a secret; a line that gives one a value is.
    """
    bad = []
    for line in text.splitlines():
        stripped = line.strip()
        if not SECRET.search(stripped) or REDACTED.search(stripped):
            continue
        if NAMES_ONLY.match(stripped) or HEADING_ONLY.match(stripped):
            continue        # the line names a secret but carries none
        bad.append(stripped[:80])
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src", default=DEFAULT_SRC, help="the capture directory (read-only)")
    ap.add_argument("--check", action="store_true", help="say whether the fixtures are up to date, write nothing")
    args = ap.parse_args()

    if not os.path.isdir(args.src):
        print(f"no capture directory at {args.src}", file=sys.stderr)
        return 2
    os.makedirs(FIXTURES, exist_ok=True)
    table, stale, written = {}, [], []
    for source, name in sorted(NAMES.items()):
        path = os.path.join(args.src, source + ".txt")
        if not os.path.exists(path):
            print(f"missing capture: {source}.txt", file=sys.stderr)
            return 2
        with open(path) as fh:
            text = fh.read()
        bad = check_secrets(name, text)
        if bad:
            print(f"{name}: a secret is still in it: {bad[0]}", file=sys.stderr)
            return 2
        out = mask_text(text, table)
        target = os.path.join(FIXTURES, name + ".txt")
        current = ""
        if os.path.exists(target):
            with open(target) as fh:
                current = fh.read()
        if current != out:
            stale.append(name)
            if not args.check:
                with open(target, "w") as fh:
                    fh.write(out)
                written.append(name)
    if args.check:
        print("stale fixtures: " + (", ".join(stale) if stale else "none"))
        return 1 if stale else 0
    print(f"{len(NAMES)} fixtures, {len(table)} masked MAC addresses")
    if written:
        print("written: " + ", ".join(written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
