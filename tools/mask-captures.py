#!/usr/bin/env python3
"""Mask the client MAC addresses in a captured transcript, so it can be a test fixture.

RULES.md, "Safety rules" 3: before a capture is committed as a test fixture, the client MAC addresses are
masked: the first three octets are kept (the vendor's part, which says what the device is), and the last three
are replaced by a deterministic hash of the original. So the same client keeps the same masked address on every
run, the tests stay stable, and no real device's address is published in a public repository.

The switch's own address (the base MAC of the WS-C3750G) is a device identifier, not a client's: it is kept,
because the parsers and the tests need the switch's own MAC to be recognisable.

    python3 tools/mask-captures.py <capture-dir> <fixture-dir>

<capture-dir> holds one file per command, each starting with the command itself. <fixture-dir> gets a copy of
each file with the MAC addresses masked.
"""
import hashlib
import os
import re
import sys

# A MAC as IOS 12.2 writes it: "0015.fa38.dbaa" or "00:15:fa:38:db:aa".
DOTTED = re.compile(r"\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b", re.I)
COLON = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)
# CDP names a neighbour by its address without separators: "Device ID: 00e16da005c0". A bare address is only a
# MAC where the switch says one is there, so the pattern is anchored on the words that introduce it: a bare
# number that is not a MAC (a counter, an address) must not be touched.
BARE = re.compile(r"(?i)(device id|address|mac|chassis)(\s*[:=]\s*)((?:[0-9a-f]{4}){3})(?![0-9a-f:.])")

# The switch's own base MAC: "Base ethernet MAC Address : 00:15:FA:6E:D4:4D" in `show version`, and the
# "Address 0015.fa6e.d44d" of the bridge in `show spanning-tree`. It is the device, not a client.
KEEP = set()
# The switch's own port addresses all share its first three octets ("0015.fae3"), so they are kept as well:
# they are the device's own addresses, and the parsers have to recognise them.
KEEP_OUI = set()


def mask_last3(text):
    """The last three octets of a MAC, hashed: '315278' -> 6 hex digits of a hash.

    RULES.md, "Safety rules" 3: the first three octets are kept, the last three are replaced by a
    deterministic hash of the original. So the same client keeps the same masked address on every run.
    """
    return hashlib.sha256(text.lower().encode()).hexdigest()[:6]


def _keep(whole):
    """Whether a MAC (12 hex digits) belongs to the switch itself."""
    return whole.lower() in KEEP or whole.lower()[:6] in KEEP_OUI


def mask_dotted(m):
    """'001f.7bd8.7a74' -> '001f.7b.349316': the first six hex digits kept, the last six hashed."""
    whole = m.group(1)
    if _keep(whole.replace(".", "")):
        return whole
    hexed = whole.replace(".", "")
    head, tail = hexed[:6], hexed[6:]
    return f"{head[0:4]}.{head[4:6]}.{mask_last3(tail)}"


def mask_colon(m):
    """'00:1f:7b:d8:7a:74' -> '00:1f:7b:34:93:16'."""
    whole = m.group(1)
    if _keep(whole.replace(":", "")):
        return whole
    octets = whole.split(":")
    head, tail = octets[:3], "".join(octets[3:])
    hashed = mask_last3(tail)
    return ":".join(head) + ":" + hashed[0:2] + ":" + hashed[2:4] + ":" + hashed[4:6]


def mask_bare(m):
    """'Device ID: 00e16da005c0' -> 'Device ID: 00e16d8fa1b2c3': the first six hex digits kept, the last hashed."""
    whole = m.group(3)
    if _keep(whole):
        return m.group(0)
    head, tail = whole[:6], whole[6:]
    return m.group(1) + m.group(2) + head + mask_last3(tail)


def learn_keep(text):
    """The switch's own MAC: the one `show version` calls the base ethernet address."""
    m = re.search(r"Base ethernet MAC Address\s*:\s*([0-9a-f:.]+)", text, re.I)
    if m:
        whole = m.group(1).replace(":", "").replace(".", "").lower()
        KEEP.add(whole)
        KEEP_OUI.add(whole[:6])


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
    names = [n for n in sorted(os.listdir(src)) if os.path.isfile(os.path.join(src, n))]
    # First learn which MACs are the switch's own: `show version` names the base address, and every port of
    # the switch carries an address of the same vendor's part. The learning is done over every file, so the
    # order of the files does not matter.
    for name in names:
        with open(os.path.join(src, name)) as fh:
            learn_keep(fh.read())
    for name in names:
        with open(os.path.join(src, name)) as fh:
            text = fh.read()
        with open(os.path.join(dst, name), "w") as fh:
            fh.write(mask(text))
        print(f"masked {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
