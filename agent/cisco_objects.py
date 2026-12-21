"""Global objects the Catalyst backend owns outright: plain global lines (`ip route ...`) and sub-mode blocks (`ip
access-list extended ...`, `ip dhcp pool ...`) that the agent creates, changes in place and removes again
(docs/cisco.md, "Layer 3" and "Switch ACL rules"). cisco_l3.py and cisco_acl.py render into it; cisco.py and
cisco_drift.py call it to compare with the running config and to turn one state into another.

A block of this kind is a list of lines: an unindented line is an object, the lines indented by one space after it
are its children. An object that disappears is removed with `no <object>`, but only if the agent made it: the
applied record says which (live()).
  * A DHCP pool's child is identified by its first word (`network`, `default-router`); a changed one is written
    again, a removed one gets `no <first word>`.
  * An access list's children are its entries in order, written without sequence numbers (IOS numbers them 10,
    20, ...). What counts is the order of the entries, not their numbers: see acl_changes().

Nothing here talks to the switch or imports cisco.py.
"""

import re

# Keys of the desired config held here. No digits: cisco_drift.is_interface() takes a key with a digit for an
# interface name.
KEYS = ("acl", "isolation", "routing", "dhcp-pools")
ACL_PREFIX = "ip access-list extended "
STEP = 1000   # the spacing acl_changes() renumbers a list to, so new entries fit between the kept ones

# IOS's names for well-known ports in `show running-config` (16.12, read on a 3850 by writing every port number from
# 7 to 15002 that has a name and reading the list back). A port IOS names but this table lacks shows as drift once
# and is then left alone (cisco_drift.Repairs).
PORT_NAMES = {
    "tcp": {"echo": 7, "discard": 9, "daytime": 13, "chargen": 19, "ftp-data": 20, "ftp": 21, "telnet": 23,
            "smtp": 25, "whois": 43, "tacacs": 49, "domain": 53, "gopher": 70, "finger": 79, "www": 80,
            "hostname": 101, "pop2": 109, "pop3": 110, "sunrpc": 111, "ident": 113, "nntp": 119, "msrpc": 135,
            "bgp": 179, "irc": 194, "pim-auto-rp": 496, "exec": 512, "login": 513, "cmd": 514, "lpd": 515,
            "talk": 517, "uucp": 540, "klogin": 543, "kshell": 544, "onep-plain": 15001, "onep-tls": 15002},
    "udp": {"echo": 7, "discard": 9, "time": 37, "nameserver": 42, "tacacs": 49, "domain": 53, "bootps": 67,
            "bootpc": 68, "tftp": 69, "sunrpc": 111, "ntp": 123, "netbios-ns": 137, "netbios-dgm": 138,
            "netbios-ss": 139, "snmp": 161, "snmptrap": 162, "xdmcp": 177, "dnsix": 195, "mobile-ip": 434,
            "pim-auto-rp": 496, "isakmp": 500, "biff": 512, "who": 513, "syslog": 514, "talk": 517, "rip": 520,
            "ripv6": 521, "non500-isakmp": 4500},
}
ACE_RE = re.compile(r"(?:\d+ )?(permit|deny) (\S+) (.*)")


def is_acl(parent):
    return parent.startswith(ACL_PREFIX)


def canonical_child(parent, child):
    """A child line as the agent writes it: single spaces; in an access list no sequence number and numeric ports
    (IOS shows `10 deny   tcp ... eq domain` for `deny tcp ... eq 53`); `lease 0 1 0` as `lease 0 1` (IOS drops
    zero minutes)."""
    c = " ".join(child.split())
    if is_acl(parent):
        m = ACE_RE.fullmatch(c)
        if m:
            names = PORT_NAMES.get(m.group(2), {})
            words = m.group(3).split()
            for i in range(1, len(words)):
                if words[i - 1] in ("eq", "range", "gt", "lt", "neq") or (i >= 2 and words[i - 2] == "range"):
                    words[i] = str(names.get(words[i], words[i]))
            c = f"{m.group(1)} {m.group(2)} {' '.join(words)}"
    elif parent.startswith("ip dhcp pool "):
        c = re.sub(r"^(lease \d+ \d+) 0$", r"\1", c)
    return c


def tree(lines):
    """[(object, [children])] in order; children without their leading space."""
    out = []
    for l in lines or []:
        if l[:1] == " ":
            if out:
                out[-1][1].append(l.strip())
        else:
            out.append((l, []))
    return out


def live(desired, record, sections):
    """The lines of this key as the switch runs them, for the objects `desired` or the applied `record` names (what
    the agent wants, and what it made earlier): the base that changes() turns into `desired`. `sections` is
    cisco_drift.parse_running()'s map, which has every top-level line of the running config as a key."""
    out, seen = [], set()
    for parent, _ in tree(desired) + tree(record):
        if parent in seen or parent not in sections:
            continue
        seen.add(parent)
        out.append(parent)
        out += [f" {canonical_child(parent, c)}" for c in sections[parent]]
    return out


def diff(desired, sections):
    """cisco_drift.Diff for every object of `desired` the switch lacks or runs otherwise."""
    import cisco_drift as drift   # not at the top: cisco_drift imports this module
    out = []
    for parent, kids in tree(desired):
        if parent not in sections:
            out.append(drift.Diff(f"missing: {parent}", "missing", line=parent))
            continue
        have = [canonical_child(parent, c) for c in sections[parent]]
        if is_acl(parent):
            d = [drift.Diff(f"{parent}: missing: {c}", "missing", line=c) for c in kids if c not in have]
            d += [drift.Diff(f"{parent}: unwanted: {c}", "unwanted", line=c) for c in have if c not in kids]
            if not d and have != kids:
                d.append(drift.Diff(f"{parent}: entries in another order", "missing", line=parent))
            out += d
            continue
        hk = {c.split()[0]: c for c in have}
        wk = {c.split()[0]: c for c in kids}
        out += [drift.Diff(f"{parent}: missing: {c}", "missing", line=c) for i, c in wk.items() if hk.get(i) != c]
        out += [drift.Diff(f"{parent}: unwanted: {c}", "unwanted", line=c) for i, c in hk.items() if i not in wk]
    return out


def _lcs(a, b):
    """Index pairs (i, j) of a longest common subsequence of a and b."""
    n, m = len(a), len(b)
    t = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            t[i][j] = t[i + 1][j + 1] + 1 if a[i] == b[j] else max(t[i + 1][j], t[i][j + 1])
    out, i, j = [], 0, 0
    while i < n and j < m:
        if a[i] == b[j]:
            out.append((i, j))
            i, j = i + 1, j + 1
        elif t[i + 1][j] >= t[i][j + 1]:
            i += 1
        else:
            j += 1
    return out


def acl_changes(parent, want, have):
    """Commands that turn access list `parent` with entries `have` into `want` without the entries that stay ever
    leaving it. IOS silently drops an entry equal to one the list already has (16.12, no message), so rewriting
    the list by sequence number loses every entry that moved up; deleting the list first would let traffic through
    until it is written again. So: the list is renumbered to STEP spacing; the longest run of entries both lists
    share, in order, stays; each new entry goes right after the kept entry before it (so it takes effect before
    the entry it replaces goes); the rest is deleted; and IOS numbers the list 10, 20, ... again. An entry that
    only moves is deleted before it is written again, the one moment an entry is missing."""
    name = parent[len(ACL_PREFIX):]
    seq = [STEP * (i + 1) for i in range(len(have))]
    keep = _lcs(have, want)
    at = {j: i for i, j in keep}   # want index -> have index of the kept entries
    adds, before, run = [], 0, 0   # `before`: the sequence number of the kept entry before the current gap
    for j, entry in enumerate(want):
        if j in at:
            before, run = seq[at[j]], 0
        else:
            run += 1
            adds.append((before + run, entry))
    kept = set(at.values())
    gone = [i for i in range(len(have)) if i not in kept]
    readded = {e for _, e in adds}
    moved = [i for i in gone if have[i] in readded]
    body = [f" no {seq[i]}" for i in moved] + [f" {s} {e}" for s, e in adds]
    body += [f" no {seq[i]}" for i in gone if i not in moved]
    return [f"ip access-list resequence {name} {STEP} {STEP}", parent] + body + [
        " exit", f"ip access-list resequence {name} 10 10"]


def changes(desired, applied):
    """(adds, removals): the commands that turn the objects of `applied` into those of `desired`. An object both have
    is changed in place (acl_changes() for an access list; a DHCP pool child by child). An object only `applied`
    has is removed whole."""
    have = dict(tree(applied))
    want = tree(desired)
    adds, removals = [], []
    for parent, kids in want:
        old = have.get(parent)
        if old is None:
            adds += [parent] + [f" {c}" for c in kids] + ([" exit"] if kids else [])
        elif old == kids:
            continue
        elif is_acl(parent):
            adds += acl_changes(parent, kids, old)
        else:
            hk = {c.split()[0]: c for c in old}
            wk = {c.split()[0]: c for c in kids}
            body = [f" no {i}" for i in hk if i not in wk] + [f" {c}" for i, c in wk.items() if hk.get(i) != c]
            adds += [parent] + body + [" exit"]
    names = {p for p, _ in want}
    removals += [f"no {p}" for p in have if p not in names]
    return adds, removals
