"""EdgeOS output -> plain data: the parsers for the EdgeRouter backend (docs/edgeos.md).

Every parser here is a pure function of one command's output, written from the captured output of an
EdgeRouter Lite 3-Port on EdgeOS v3.0.1 (2026-12-24, redacted). The tests in tests/test_edgeos.py run them
against those captures. Nothing here talks to a device.

The EdgeOS CLI is Vyatta's: `show` commands, and a few reads of /proc and /sys. The shapes are:

  show interfaces detail   one block per interface: flags, mtu, link/ether, inet/inet6, Description, and
                            the RX:/TX: counter blocks
  show interfaces          one line per interface: address, S/L state letters, Description
  show interfaces ethernet ethN physical   Speed, Duplex, Link detected
  show arp                 the neighbour table: address, HWtype, HWaddress, Flags, Iface
  show dhcp leases         IP address, Hardware Address, Lease expiration, Pool, Client Name
  show dhcp statistics     pool, pool size, # leased, # avail
  show ip route            the routing table, one route per line
  show system uptime       the uptime and the load average
  show system memory       total / used / free, in kB
  show version             version, build, HW model, HW S/N, uptime
"""

import re

# An interface's name: eth0, eth1.20, lo, imq0. A VLAN interface is written "eth1.20@eth1".
IFACE = re.compile(r"^(?P<name>[a-z][a-z0-9]*(?:\.\d+)?)(?:@(?P<parent>[a-z0-9]+))?$")
# A MAC address as EdgeOS writes it.
MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


class ParseError(ValueError):
    """The output is not what the parser was written for."""


def _int(text):
    """An integer, or None when the text is not one."""
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def clean(text):
    """The output as a terminal would show it: no trailing spaces, no control characters."""
    out = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        out.append(line.rstrip())
    return "\n".join(out)


def _strip_echo(text, command):
    """The output without the command line the shell echoed first."""
    body = clean(text)
    lines = body.split("\n")
    if lines and lines[0].lstrip().startswith("$"):
        lines = lines[1:]
    return "\n".join(lines).strip("\n")


# --- show interfaces detail ----------------------------------------------------------------------------

def interfaces_detail(text):
    """{interface: what `show interfaces detail` says of it}, in the device's order.

    Each entry has: name, parent (the interface a VLAN sits on), state ("up"/"down"), link (the carrier),
    admin (the interface is not disabled), mtu, mac, addresses (list of "ip/prefix"), vlan (the VLAN id of a
    VLAN interface), description, and the counters (rx_bytes, rx_packets, rx_errors, rx_dropped,
    rx_multicast, tx_bytes, tx_packets, tx_errors, tx_dropped).

    The blocks are cut on a line that starts with the interface's name and a colon.
    """
    body = _strip_echo(text, "show interfaces detail")
    blocks, current = {}, None
    for line in body.split("\n"):
        m = re.match(r"^([a-z][a-z0-9]*(?:\.\d+)?)(?:@([a-z0-9]+))?:\s*(.*)$", line)
        if m:
            current = m.group(1)
            blocks[current] = {"name": current, "parent": m.group(2), "state": "down", "link": False,
                               "admin": True, "mtu": None, "mac": None, "addresses": [], "vlan": None,
                               "description": "", "counters": {}}
            flags = m.group(3)
            blocks[current]["state"] = "up" if re.search(r"\bstate UP\b", flags) else "down"
            blocks[current]["link"] = "LOWER_UP" in flags
            blocks[current]["admin"] = "UP" in flags.split(",")
            continue
        if current is None:
            continue
        b = blocks[current]
        m = re.match(r"^\s+link/ether ([0-9a-f:]{17})", line)
        if m:
            b["mac"] = m.group(1)
            continue
        m = re.match(r"^\s+inet ([0-9.]+)/(\d+)", line)
        if m:
            b["addresses"].append(f"{m.group(1)}/{m.group(2)}")
            continue
        m = re.match(r"^\s+inet6 ([0-9a-f:]+)/(\d+)", line)
        if m:
            b["addresses"].append(f"{m.group(1)}/{m.group(2)}")
            continue
        m = re.match(r"^\s+mtu (\d+)", line)
        if m:
            b["mtu"] = int(m.group(1))
            continue
        m = re.match(r"^\s+Description:\s*(.*)$", line)
        if m:
            b["description"] = m.group(1).strip()
            continue
        m = re.match(r"^\s+(RX|TX):", line)
        if m:
            b["counters"]["_next"] = m.group(1)
            continue
        # The counter line: "60592245816230 43966811860          0     212728          0      39943"
        c = b["counters"].pop("_next", None)
        if c and re.match(r"^\s+\d+\s+\d+", line):
            f = line.split()
            if len(f) >= 6:
                if c == "RX":
                    b["counters"].update({"rx_bytes": _int(f[0]), "rx_packets": _int(f[1]),
                                           "rx_errors": _int(f[2]), "rx_dropped": _int(f[3]),
                                           "rx_multicast": _int(f[5])})
                else:
                    b["counters"].update({"tx_bytes": _int(f[0]), "tx_packets": _int(f[1]),
                                           "tx_errors": _int(f[2]), "tx_dropped": _int(f[3])})
    if not blocks:
        raise ParseError("show interfaces detail: no interfaces in the answer")
    return blocks


def physical(text, interface=None):
    """{speed (Mb/s), full (bool), link (bool), autoneg (bool)} from `show interfaces ethernet ethN physical`."""
    body = _strip_echo(text, f"show interfaces ethernet {interface} physical" if interface else "show")
    m = re.search(r"Speed:\s*(\d+)Mb/s", body)
    speed = int(m.group(1)) if m else 0
    m = re.search(r"Duplex:\s*(\w+)", body)
    full = bool(m and m.group(1).lower().startswith("full"))
    m = re.search(r"Link detected:\s*(\w+)", body)
    link = bool(m and m.group(1).lower() == "yes")
    m = re.search(r"Auto-negotiation:\s*(\w+)", body)
    autoneg = bool(m and m.group(1).lower() == "on")
    if not speed:
        raise ParseError(f"show interfaces ethernet {interface} physical: no speed in the answer")
    return {"speed": speed, "full": full, "link": link, "autoneg": autoneg}


# --- show interfaces -------------------------------------------------------------------------------------

def interfaces_brief(text):
    """{interface: {address, state, link, description}} from `show interfaces`.

    The columns: Interface, IP Address, S/L (state and link as letters), Description. The state letter is
    "u" (up), "A" (admin down) or "D"; the link letter "u" (up) or "D".
    """
    body = _strip_echo(text, "show interfaces")
    out = {}
    for line in body.split("\n"):
        m = re.match(r"^(\S+)\s+(\S+)\s+([uAD])\/([uAD])\s*(.*)$", line)
        if m:
            name, addr, state, link, desc = m.groups()
            out[name] = {"address": addr, "state": state, "link": link, "description": desc.strip()}
            continue
        # The second line of a dual-stack interface: "             ::1/128" with no name of its own.
        m = re.match(r"^\s+([0-9a-f:]+/\d+)\s*$", line)
        if m and out:
            out[list(out)[-1]].setdefault("addresses", []).append(m.group(1))
    return out


# --- ip -d link -------------------------------------------------------------------------------------------

def vlan_links(text):
    """{interface: vlan id} from `ip -d link`: the line "vlan protocol 802.1Q id 40" names its interface."""
    out = {}
    current = None
    for line in clean(text).split("\n"):
        m = re.match(r"^\d+:\s+([a-z][a-z0-9.]*)@?[^:]*:", line)
        if m:
            current = m.group(1)
            continue
        m = re.search(r"vlan protocol 802\.1Q id (\d+)", line)
        if m and current:
            out[current] = int(m.group(1))
    return out


# --- show arp --------------------------------------------------------------------------------------------

def arp(text):
    """{interface: [{mac, ip, flags}]} from `show arp`: the complete neighbour entries.

    An "(incomplete)" entry has no MAC address yet and is left out: it is a probe, not a client.
    """
    body = _strip_echo(text, "show arp")
    out = {}
    for line in body.split("\n"):
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S*)\s+(\S+)\s*$", line)
        if not m:
            continue
        ip, kind, mac, flags, _mask, iface = m.groups()
        if kind != "ether" or not MAC.match(mac):
            continue
        out.setdefault(iface, []).append({"ip": ip, "mac": mac, "flags": flags})
    return out


# --- show dhcp leases ------------------------------------------------------------------------------------

def dhcp_leases(text):
    """[{ip, mac, expiry, pool, name}] from `show dhcp leases`.

    The expiration is written "2026/12/25 15:40:45"; it is kept as the epoch seconds it means, or None
    when the date cannot be read.
    """
    body = _strip_echo(text, "show dhcp leases")
    out = []
    for line in body.split("\n"):
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s+(\S+\s+\S+)\s+(\S+)\s*(.*)$", line)
        if not m:
            continue
        ip, mac, when, pool, name = m.groups()
        out.append({"ip": ip, "mac": mac, "expiry": lease_expiry(when), "pool": pool,
                    "name": name.strip() or None})
    return out


def lease_expiry(when):
    """"2026/12/25 15:40:45" -> the epoch seconds it means, or None."""
    import calendar
    import time as _time
    m = re.match(r"^(\d{4})/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})$", when.strip())
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    try:
        return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    except (ValueError, OverflowError):
        return None


def dhcp_statistics(text):
    """{pool: {size, leased, available}} from `show dhcp statistics`."""
    body = _strip_echo(text, "show dhcp statistics")
    out = {}
    for line in body.split("\n"):
        m = re.match(r"^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", line)
        if m:
            pool, size, leased, avail = m.groups()
            out[pool] = {"size": int(size), "leased": int(leased), "available": int(avail)}
    return out


# --- show ip route ---------------------------------------------------------------------------------------

def routes(text):
    """[{prefix, via, intf, kind, metric}] from `show ip route`.

    A static route is "S    *> 0.0.0.0/0 [210/0] via 203.0.113.1, eth0"; a connected one is
    "C    *> 198.18.1.0/27 is directly connected, eth1". The kind is the first letter of the first column.

    The prefix may be redacted in a capture ("<PUBLIC-IP>/24"), and such a route is left out: the agent
    reports a route it cannot name.
    """
    body = _strip_echo(text, "show ip route")
    out = []
    for line in body.split("\n"):
        m = re.match(r"^(?P<kind>[A-Z])[A-Z0-9]*\s+(?P<sel>\*>|\*)\s+(?P<prefix>\S+)"
                     r"(?:\s+\[(?P<metric>\d+)/(?P<dist>\d+)\])?"
                     r"(?:\s+via\s+(?P<via>\S+))?"
                     r"(?:\s+is directly connected)?\s*,\s*(?P<intf>\S+)\s*$", line)
        if not m:
            continue
        prefix = m.group("prefix")
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", prefix):
            continue        # a redacted prefix: no route to report
        via = m.group("via")
        if via is not None and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", via):
            via = None     # a redacted next hop: the route is reported without one
        out.append({"prefix": prefix, "via": via, "intf": m.group("intf"),
                    "kind": m.group("kind"),
                    "metric": int(m.group("metric")) if m.group("metric") else None})
    return out


# --- system ----------------------------------------------------------------------------------------------

def uptime(text):
    """The uptime in seconds from `show system uptime`, or None.

    `uptime(1)` writes the time up in the shape the span calls for: `up 277 days, 16:29`, `up 1 day, 32 min`,
    `up 1 day,  1:05`, `up 5 min`, `up 3:07`, `up 2 hours`. A day count, an `H:MM` (or `H:MM:SS`) and a count of
    hours, minutes or seconds may each be there, and any may be missing.
    """
    body = _strip_echo(text, "show system uptime")
    m = re.search(r"\bup\s+(.*?)(?:,\s+\d+\s+users?\b|,\s+load average\b|$)", body, re.M)
    if not m:
        return None
    span = m.group(1)
    seconds, found = 0, False
    clock = re.search(r"(\d+):(\d+)(?::(\d+))?", span)
    if clock:
        hours, minutes, secs = clock.groups()
        seconds += (int(hours) * 60 + int(minutes)) * 60 + int(secs or 0)
        found = True
        span = span[:clock.start()] + span[clock.end():]
    for number, unit in re.findall(r"(\d+)\s+(day|hour|hr|min|minute|sec)s?\b", span):
        seconds += int(number) * {"day": 86400, "hour": 3600, "hr": 3600, "min": 60, "minute": 60, "sec": 1}[unit]
        found = True
    return seconds if found else None


def load_average(text):
    """The three load averages from `show system uptime`, as floats."""
    body = _strip_echo(text, "show system uptime")
    m = re.search(r"load average:\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)", body)
    return [float(m.group(i)) for i in (1, 2, 3)] if m else []


def memory(text):
    """{total, used, free, available} in kB from `show system memory`."""
    body = _strip_echo(text, "show system memory")
    m = re.search(r"^Mem:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", body, re.M)
    if not m:
        return {}
    total, used, free, _shared, _cache, available = (int(g) for g in m.groups())
    return {"total": total, "used": used, "free": free, "available": available}


def version(text):
    """{version, build, model, serial} from `show version`."""
    body = _strip_echo(text, "show version")
    out = {}
    for key, pattern in (("version", r"^Version:\s*(\S+)"), ("build", r"^Build ID:\s*(\S+)"),
                         ("model", r"^HW model:\s*(.+?)\s*$"), ("serial", r"^HW S/N:\s*(\S+)")):
        m = re.search(pattern, body, re.M)
        if m:
            out[key] = m.group(1)
    if "version" not in out:
        raise ParseError("show version: no version in the answer")
    return out


# --- show ubnt offload ----------------------------------------------------------------------------------

def offload(text):
    """What `show ubnt offload` says about the device's modules.

    The Traffic Analysis module (DPI) is what decides whether the router can identify traffic at all, so the
    reading keeps what the command says instead of assuming: {"dpi": "disabled", "dpi_version": "1.564",
    "ip_forwarding": True, "ipv4_vlan": True}. A module that is not in the answer is left out.
    """
    body = _strip_echo(text, "show ubnt offload")
    out = {}
    m = re.search(r"^\s*dpi\s*:\s*(\S+)", body, re.M)
    if m:
        out["dpi"] = m.group(1).lower()
    m = re.search(r"^\s*version\s*:\s*(\S+)", body, re.M)
    if m:
        out["dpi_version"] = m.group(1)
    # The IPv4/IPv6 blocks: "forwarding: enabled" under each.
    for name in ("IPv4", "IPv6"):
        block = re.search(rf"^{name}\s*$(.*?)(?=^\S|\Z)", body, re.M | re.S)
        if not block:
            continue
        m = re.search(r"^\s*forwarding:\s*(\S+)", block.group(1), re.M)
        if m:
            out[f"{name.lower()}_forwarding"] = m.group(1).lower() == "enabled"
    return out


# --- show hardware cpu ----------------------------------------------------------------------------------

def hardware_cpu(text):
    """{architecture, cpus, model} from `show hardware cpu` (the CPU's static description)."""
    body = _strip_echo(text, "show hardware cpu")
    out = {}
    m = re.search(r"^Architecture:\s*(\S+)", body, re.M)
    if m:
        out["architecture"] = m.group(1)
    m = re.search(r"^CPU\(s\):\s*(\d+)", body, re.M)
    if m:
        out["cpus"] = int(m.group(1))
    m = re.search(r"^BogoMIPS:\s*(\S+)", body, re.M)
    if m:
        out["bogomips"] = m.group(1)
    return out


# --- /proc/net/dev ------------------------------------------------------------------------------------

def net_dev(text):
    """{interface: vlan id} from /proc/net/dev: the names of the VLAN interfaces.

    The file lists one line per interface, and a VLAN interface is named for the VLAN it carries:
    "eth1.20" is VLAN 20 on eth1. This is the reading's source of the VLAN ids: `ip -d link` says the
    same thing, but it is a command and not on the allow-list, while this file is.

    The interfaces that are not VLANs (eth0, eth1, eth2, lo, imq0) are left out.
    """
    out = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*([a-z][a-z0-9]*(?:\.\d+)?):\s", line)
        if not m:
            continue
        name = m.group(1)
        vlan = re.fullmatch(r"[a-z][a-z0-9]*\.(\d+)", name)
        if vlan:
            out[name] = int(vlan.group(1))
    return out


# --- /proc/cpuinfo ------------------------------------------------------------------------------------

def cpuinfo(text):
    """The CPU's own description, from /proc/cpuinfo.

    The file is a list of "key : value" lines, one block per processor. The reading keeps the keys
    the agent can use: {"system_type", "model", "bogomips", "isa", "processors"}.

    `show hardware cpu` says the same thing in the EdgeOS CLI's own words; this is the file under it.
    """
    out = {"processors": []}
    for line in clean(text).split("\n"):
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "processor":
            out["processors"].append(value)
        elif key == "system type":
            out["system_type"] = value
        elif key == "cpu model":
            out["model"] = value
        elif key == "bogomips":
            out["bogomips"] = value
        elif key == "isa":
            out["isa"] = value
    return out


# --- the thermal zone ----------------------------------------------------------------------------------

def temperature(text):
    """The temperature in degrees Celsius from /sys/class/thermal/thermal_zone0/temp, or None.

    The file holds a number in millidegrees. When the zone is not there the `cat` fails and the
    answer is the shell's error: this device has no thermal zone at all, and the reading must say
    so (None) rather than invent a temperature.
    """
    body = clean(text)
    m = re.search(r"^\s*(-?\d+)\s*$", body, re.M)
    if not m:
        return None
    value = int(m.group(1))
    # The kernel writes millidegrees; a zone that reads under 1000 is already in degrees.
    return value / 1000.0 if abs(value) >= 1000 else float(value)


# --- helpers for the payload ---------------------------------------------------------------------------

def ip_to_cidr(address):
    """The address of an interface as "ip/prefix", or None."""
    return address.split()[0] if address else None


def netmask_to_prefix(netmask):
    """The prefix length of a dotted netmask, or None."""
    try:
        return sum(bin(int(o)).count("1") for o in netmask.split("."))
    except (AttributeError, ValueError):
        return None
