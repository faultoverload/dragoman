"""Layer 3 of the Dell N-Series backend: networks routed on the switch, static routes, DHCP server and relay, as UniFi asks for them
(docs/protocol.md, "Layer 3") and as the running config has them. Both are a set of words: a line of the whole switch, a block
("interface vlan 30", "ip dhcp pool UNIFI-30"), or "block: line". Pure functions; docs/dellos6.md, "Routing"."""
import ipaddress
import re

import cisco_l3

POOL = "ip dhcp pool UNIFI-"
BLOCK = re.compile(r"interface vlan \d+|ip dhcp pool \S+")
LINES = re.compile(r"ip routing|service dhcp|ip route .+|ip dhcp excluded-address .+")
MAX_VID = 4093


def said(blocks, whole):
    """The words of a running config: {block: its lines} and the lines of the whole switch."""
    out = set()
    for name, lines in blocks.items():
        if BLOCK.fullmatch(name):
            out |= {name} | {f"{name}: {_line(x)}" for x in lines}
    return frozenset(out | {_line(x) for x in whole if LINES.fullmatch(x)})


def _line(x):
    """However the switch lists it: without the zeros at the end of a lease, with both ends of a range of one address."""
    x = re.sub(r"^(lease \d+(?: [1-9]\d*)?)(?: 0)+$", r"\1", x)
    x = re.sub(r"^(ip dhcp excluded-address )(\S+)$", r"\1\2 \2", x)
    x = re.sub(r"^(ip helper-address \S+) dhcp$", r"\1", x)
    return re.sub(r"^(ip route \S+ \S+ )(?:vlan ?|vl)0*(\d+)", r"\1vlan \2", x, flags=re.I)


def asked(kv, hand, vlans, carried, notes):
    """The words for UniFi's config. `hand` are those of the switch that are not the agent's: they stay, and what would touch them is left
    out. `vlans` are those of UniFi, `carried` those on the uplink. ValueError: it cannot be done in part."""
    l3, out, by_id, routed = cisco_l3.parse(kv), set(), {}, []
    if not l3["enabled"]:
        return out
    for n, i in sorted(l3["ifaces"].items()):
        name = f"network {i.get('name', n)!r}"
        try:
            vid, addr = int(i.get("vlan", "")), ipaddress.ip_interface(f"{i['ip']}/{i['mask']}")
        except (KeyError, ValueError):
            notes.append(f"{name} is NOT routed: no valid VLAN or address")
            continue
        block = f"interface vlan {vid}"
        why = "the address of the switch itself is in VLAN 1" if vid == 1 else f"the switch has no VLAN {vid}" if vid not in vlans or vid > MAX_VID else \
            f"{block} is set by hand" if block in hand else "Isolate Network is on, and the switch would not keep it apart" if i.get("purpose") == "guest" else ""
        if why and i.get("type") is None:       # the way to the gateway: without it the others would have no way out
            raise ValueError(f"nothing is routed: {why}")
        if i.get("type") is None and vid not in carried:
            raise ValueError(f"nothing is routed: the uplink does not carry VLAN {vid}, the way to the gateway")
        if why:
            notes.append(f"{name} is NOT routed: {why}")
            continue
        by_id[i.get("id", str(n))] = vid
        routed += [vid] * (i.get("type") is not None)
        out |= {block, f"{block}: ip address {addr.ip} {addr.netmask}"}
        if i.get("opmode") == "dhcp_relay":
            out |= {f"{block}: ip helper-address {s}" for s in i["relay"] if cisco_l3._is_ip(s)}
        elif i.get("opmode") == "dhcp_server":
            out |= _pool(vid, addr, i, notes)
    if not by_id:
        return set()
    for i in l3["ifaces"].values():
        for r in i["routes"].values():
            if line := cisco_l3._route(r, by_id, notes):
                line = _line(line)
                to = line.split()[2:4]
                if any(h.split()[2:4] == to for h in hand if h.startswith("ip route ")):
                    notes.append(f"the switch has a route to {' '.join(to)} set by hand: UniFi's is NOT set")
                else:
                    out.add(line)
    out.add("ip routing")
    if any(x.startswith(POOL) for x in out):
        out.add("service dhcp")
    if len(routed) > 1:
        notes.append(f"VLANs {sorted(routed)} are routed by the switch: what goes from one to another does NOT pass the firewall of the gateway")
    return out - hand


def _pool(vid, addr, i, notes):
    lines, excluded, said_ = cisco_l3._dhcp_pool(vid, addr, i)
    notes += said_
    if not lines:
        return set()
    name, out = f"{POOL}{vid}", set()
    for x in map(str.strip, lines[1:]):
        if x.startswith("dns-server ") and len(x.split()) > 2:      # of several the switch gives out one (configuration guide, the example)
            notes.append(f"VLAN {vid}: the DHCP server gives out one DNS server, {x.split()[1]}")
            x = " ".join(x.split()[:2])
        if x.startswith("lease ") and int(x.split()[1]) > 59:
            notes.append(f"VLAN {vid}: a DHCP lease is 59 days at most")
            x = "lease 59"
        out.add(f"{name}: {x}")
    return out | {name} | set(map(_line, excluded))


def steps(a, b, on):
    """The commands to take away what is in `a` only, or (`on`) to add what is in `b` only. A pool that changes is made anew."""
    # A range of one address is typed as one (CLI guide: the second has to be greater).
    return [re.sub(r"^((?:no )?ip dhcp excluded-address (\S+)) \2$", r"\1", x) for x in _steps(a, b, on)]


def _steps(a, b, on):
    def blocks(words):
        out = {}
        for x in words:
            if BLOCK.fullmatch(x.partition(": ")[0]):
                out.setdefault(x.partition(": ")[0], set()).add(x.partition(": ")[2])
        return out
    had, has, out = blocks(a), blocks(b), []
    anew = {n for n in had if n in has and n.startswith("ip dhcp") and had[n] != has[n]}
    single = [x for x in (a - b, b - a)[on] if LINES.fullmatch(x)]
    order = ("ip dhcp excluded", "ip route ", "ip routing", "service")
    single.sort(key=lambda x: (next(n for n, s in enumerate(order) if x.startswith(s)), x))
    if not on:
        first = [x for x in single if not x.startswith("ip dhcp")]
        out += [f"no {x}" for x in reversed(first)]
        gone = sorted((had.keys() - has.keys()) | anew, key=lambda n: (n.startswith("interface"), n))
        out += [f"no {n}" for n in gone] + [f"no {x}" for x in single if x not in first]
        for n in sorted(had.keys() & has.keys() - anew):
            lines = sorted(had[n] - has[n] - {""})
            if any(x.startswith("ip address ") for x in has[n]):        # the new one takes its place
                lines = [x for x in lines if not x.startswith("ip address ")]
            if lines:
                out += [n, *("no ip address" if x.startswith("ip address ") else f"no {x}" for x in lines), "exit"]
        return out
    out += [x for x in single if x.startswith("ip dhcp")]          # before the pool, which may give out addresses at once
    for n in sorted(has, key=lambda n: (n.startswith("ip dhcp"), n)):
        new = has[n] if n in anew else has[n] - had.get(n, set())
        if new:
            out += [n, *sorted(new - {""}, key=lambda x: (not x.startswith("network "), x)), "exit"]
    return out + [x for x in single if not x.startswith("ip dhcp")]
