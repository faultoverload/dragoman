#!/usr/bin/env python3
"""Replace the MAC addresses in captured switch transcripts, so they can be test fixtures.

CONTRIBUTING.md, "Fixtures and captures": nothing from your own network goes in the repository, and MACs are
replaced by locally administered ones. This does that for a directory of captures: every MAC address (the
switch's own, its neighbours', its clients') becomes 02:00:00:00:NN:NN, numbered in the order the addresses are
first met. One address always becomes the same new one, in every file and in every notation, so what the
parsers and the tests compare (the switch's own MAC in `show version` against the bridge address in
`show spanning-tree`, a neighbour's Device ID against its address) still compares equal.

The new address is not computed from the old one, so it cannot be turned back into it. Multicast and broadcast
addresses (the protocols' own: 0100.0ccc.cccc, 01:80:c2:..., ffff.ffff.ffff) are not anyone's and stay.

Addresses are not all this tool replaces: it does not touch host names, serial numbers, descriptions, IP
addresses or the time zone. Read every file before you commit it.

    python3 tools/mask-captures.py <capture-dir> <fixture-dir>

<capture-dir> holds one file per command, each starting with the command itself. <fixture-dir> gets a copy of
each file with the MAC addresses replaced.
"""
import os
import re
import sys

# A MAC as IOS 12.2 writes it: "0015.faaa.bb01" or "00:15:fa:aa:bb:01".
DOTTED = re.compile(r"\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b", re.I)
COLON = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)
# CDP names a neighbour by its address without separators: "Device ID: 0015faaabb01". A bare address is only a
# MAC where the switch says one is there, so the pattern is anchored on the words that introduce it: a bare
# number that is not a MAC (a counter, an address) must not be touched.
BARE = re.compile(r"(?i)(device id|address|mac|chassis)(\s*[:=]\s*)((?:[0-9a-f]{4}){3})(?![0-9a-f:.])")

MAPPING = {}    # the old address (12 lower-case hex digits) -> the new one


def _new(hexed):
    """The locally administered address that stands for this one: 02:00:00:00:NN:NN, in the order met."""
    hexed = hexed.lower()
    if hexed not in MAPPING:
        n = len(MAPPING) + 1
        if n > 0xFFFF:
            raise SystemExit("more than 65535 distinct addresses: the numbering has no room")
        MAPPING[hexed] = "02000000%04x" % n
    return MAPPING[hexed]


def _protocol(hexed):
    """A multicast or broadcast address belongs to a protocol, not to a device: the low bit of the first octet."""
    return int(hexed[:2], 16) & 1 == 1


def mask_dotted(m):
    hexed = m.group(1).replace(".", "")
    if _protocol(hexed):
        return m.group(1)
    new = _new(hexed)
    return f"{new[0:4]}.{new[4:8]}.{new[8:12]}"


def mask_colon(m):
    hexed = m.group(1).replace(":", "")
    if _protocol(hexed):
        return m.group(1)
    new = _new(hexed)
    return ":".join(new[i:i + 2] for i in range(0, 12, 2))


def mask_bare(m):
    if _protocol(m.group(3)):
        return m.group(0)
    return m.group(1) + m.group(2) + _new(m.group(3))


def mask(text):
    text = DOTTED.sub(mask_dotted, text)
    text = COLON.sub(mask_colon, text)
    text = BARE.sub(mask_bare, text)
    return text


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    src, dst = argv[1], argv[2]
    os.makedirs(dst, exist_ok=True)
    # Sorted, so the same captures always give the same numbering.
    for name in sorted(n for n in os.listdir(src) if os.path.isfile(os.path.join(src, n))):
        with open(os.path.join(src, name)) as fh:
            text = fh.read()
        with open(os.path.join(dst, name), "w") as fh:
            fh.write(mask(text))
        print(f"masked {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
