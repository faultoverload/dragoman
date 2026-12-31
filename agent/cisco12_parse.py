"""Parsers for the CLI output of a Catalyst on classic IOS 12.2 (docs/cisco12.md).

Every function here is a pure function of the text one `show` command printed. They are written against the
real output of a WS-C3750G-24T-S running IOS 12.2(55)SE4, captured on 2026-12-24 and kept in
tests/fixtures/cisco12.

What the real output of this image looks like, and where it differs from what the command reference suggests:

  * `show interfaces status` prints "a-full a-1000" for a negotiated port, and "auto auto" for a port that is
    down (the reference's "full 1000" is the *configured* form, which this switch does not print);
  * `show interfaces counters` prints two tables, "Port InOctets InUcastPkts InMcastPkts InBcastPkts" and
    "Port OutOctets OutUcastPkts OutMcastPkts OutBcastPkts", not one;
  * `show interfaces counters errors` prints "Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards" and
    "Single-Col Multi-Col Late-Col Excess-Col Carri-Sen Runts Giants";
  * `show mac address-table` (not the "dynamic" form) prints the VLAN as "All" for the CPU's own addresses and
    the type in capitals ("STATIC", "DYNAMIC");
  * `show spanning-tree` prints "VLAN0001" as the block heading (not "VLAN1"), and the interface line as
    "Gi1/0/23            Root FWD 4         128.23   P2p";
  * `show vlan brief` wraps its port list over several lines and pads the status column, so the columns are
    found by their values, not by position;
  * `show environment all` is invalid input on this image, and `show lldp neighbors detail` answers
    "% LLDP is not enabled": both are facts, not parse failures.
"""

import re

from cisco_num import ascii_int

PORT = r"(?:Gi|Fa|Te|FastE|GigabitE|TenGigE)\d+(?:/\d+){1,2}"
CHANNEL = r"Po\d+"
# The short name of an interface, as `show interfaces status` and `show vlan brief` write it.
SHORT = r"(?:Gi|Fa|Te|FastE|GigabitE|TenGigE)\d+(?:/\d+){1,2}"

# The Status column of `show interfaces status`: what IOS 12.2 writes there.
STATUSES = ("connected|notconnect|disabled|err-disabled|inactive|monitoring|sfpAbsent|sfpabsent|admin-down|"
            "err-disabled|inactive")


class ParseError(ValueError):
    """The output is not the output the parser knows."""


def _int(text):
    """The number in `text`, or None when it is not one."""
    return ascii_int(str(text).strip(), 0, 2 ** 63 - 1)


def mac(dotted):
    """'0011.2233.4455' -> '00:11:22:33:44:55'. None when it is not a MAC address.

    The colon-separated form is accepted too, and a bare "02000000002e" (the way CDP names a neighbour).
    """
    h = str(dotted).strip().replace(".", "").replace(":", "").replace("-", "").lower()
    if len(h) != 12 or any(c not in "0123456789abcdef" for c in h):
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


# --- show interfaces status ---------------------------------------------------------------------------------------

def interfaces_status(text):
    """{port: {name, status, vlan, duplex, speed, type}} from `show interfaces status`.

    The port column holds the short name ("Gi1/0/1"); the Name column the description, which is empty on most
    ports. The Status column is one of "connected", "notconnect", "disabled", "err-disabled", "inactive",
    "monitoring" or "sfpAbsent". A trunk shows the VLAN "trunk" in the Vlan column. The columns are fixed, so
    they are read by position and not by counting the fields: the Name column may be empty.

    The real output of the 3750G writes "a-full a-1000" for a negotiated port and "auto auto" for a port that
    is down; "auto" is not a speed, and a port that is not connected has no speed at all.
    """
    out = {}
    for line in text.splitlines():
        line = line.rstrip()
        if not line.strip() or line.lstrip().startswith("Port "):
            continue
        # The Name column may be empty, so the columns are found by their values: the Status column is one of
        # a known set of words, and the Vlan and Duplex columns follow it. The Type column may hold a space
        # ("1000BaseSX SFP", "Not Present").
        m = re.match(rf"({SHORT})\s+(.*?)\s*({STATUSES})\s+(\S+)\s+((?:a-)?(?:full|half|auto))\s+(\S+)(?:\s+(\S.*))?$", line)
        if not m:
            continue
        port, name, status, vlan, duplex, speed, kind = m.groups()
        out[port] = {"name": name.strip(), "status": status.lower(), "vlan": vlan,
                     "duplex": duplex.lower(), "speed": speed.lower(), "type": kind or ""}
    if not out:
        raise ParseError("show interfaces status: no ports in the answer")
    return out


def status_speed(status):
    """(speed in Mbit/s, full duplex) from one port's status line. 0 and True when the link is down.

    "a-full" and "a-1000" are a negotiated port; "full" and "1000" are a configured one. "auto" is what the
    switch writes for a port that is down: it has negotiated nothing, so there is no speed and no duplex.
    """
    if status["status"] != "connected":
        return 0, True
    duplex, speed = status["duplex"], status["speed"]
    auto = duplex.startswith("a-") or speed.startswith("a-")
    d = duplex[2:] if auto else duplex
    s = speed[2:] if auto else speed
    if d in ("auto", "") or s in ("auto", ""):
        return 0, True
    full = d in ("full", "f")
    if d in ("half", "h"):
        full = False
    m = re.fullmatch(r"(\d+)", s)
    return (int(m.group(1)) if m else 0), full


# --- show interfaces counters ------------------------------------------------------------------------------------

# The counter columns of IOS 12.2, as `show interfaces counters` and `show interfaces counters errors` write
# them. They are parsed from the heading, so a column set the parser does not know is skipped rather than read
# as the wrong number.
COUNTER_HEADS = {
    "inoctets": "rx_bytes", "inucastpkts": "rx_packets", "inmcastpkts": "rx_multicast", "inbcastpkts": "rx_broadcast",
    "outoctets": "tx_bytes", "outucastpkts": "tx_packets", "outmcastpkts": "tx_multicast", "outbcastpkts": "tx_broadcast",
    "align-err": "rx_align_errors", "fcs-err": "rx_fcs_errors", "xmit-err": "tx_errors", "rcv-err": "rx_errors",
    "undersize": "rx_undersize", "outdiscards": "tx_discards",
    "single-col": "rx_single_collisions", "multi-col": "rx_multi_collisions",
    "late-col": "rx_late_collisions", "excess-col": "rx_excess_collisions", "carri-sen": "rx_carrier_sense",
    "runts": "rx_runts", "giants": "rx_giants", "input errors": "rx_errors", "output errors": "tx_errors",
}


def counters(text):
    """{port: {counter: number}} from `show interfaces counters` and `show interfaces counters errors`.

    The output has several tables, each with its own heading ("Port InOctets InUcastPkts ..."), and the same
    port appears in more than one of them. A counter the switch does not report is left out, not made up.
    """
    out, heads = {}, []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.lower().startswith("port "):
            heads = [h.lower() for h in line.split()[1:]]
            continue
        if not heads:
            continue
        f = line.split()
        if len(f) != len(heads) + 1 or not re.fullmatch(PORT, f[0]):
            continue
        port, values = f[0], f[1:]
        for head, value in zip(heads, values):
            key = COUNTER_HEADS.get(head)
            n = _int(value)
            if key and n is not None:
                out.setdefault(port, {})[key] = n
    return out


# --- show mac address-table --------------------------------------------------------------------------------------

def mac_table(text):
    """{port: [{"mac", "vlan", "static"}]} from `show mac address-table` (or the "dynamic" form).

    The heading is "Vlan Mac Address Type Ports"; the Type column is "DYNAMIC" or "STATIC". A port column may
    hold several ports separated by commas. The switch's own CPU addresses are on the VLAN "All" and on the
    port "CPU": they are not on a port, so they are left out. What is behind a link aggregation is on "Po1".
    """
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        vlan, address, kind, ports_field = f[0], f[1], f[2].lower(), f[3]
        if not re.fullmatch(r"all|\d{1,4}", vlan):
            continue
        address = mac(address)
        if not address:
            continue
        for port in ports_field.split(","):
            port = port.strip()
            if not re.fullmatch(rf"{PORT}|{CHANNEL}", port):
                continue
            out.setdefault(port, []).append({"mac": address,
                                             "vlan": None if vlan.lower() == "all" else int(vlan),
                                             "static": kind.startswith("static")})
    return out


# --- show cdp neighbors detail -----------------------------------------------------------------------------------

def cdp_neighbours(text, ports):
    """The inform's lldp_table from `show cdp neighbors detail`.

    CDP names the neighbour by its "Device ID", which on this switch is the neighbour's MAC address without
    separators ("02000000002e") for the SG300, and a hostname for a device that has one. The controller draws a
    neighbour by its MAC (the chassis id), so a neighbour whose Device ID is not a MAC is left out.

    `ports` is the list of the switch's port names, in UniFi order.
    """
    out = []
    for part in re.split(r"^-+$", text, flags=re.M):
        if not part.strip():
            continue
        device = re.search(r"^Device ID: (\S+)", part, re.M)
        iface = re.search(r"^Interface: ([^,]+),\s*Port ID \(outgoing port\): (\S+)", part, re.M)
        if not device or not iface:
            continue
        local = long_name(iface.group(1).strip())
        if local not in ports:
            continue
        chassis = mac(device.group(1))
        if not chassis:
            # Some devices are named "hostname (0011.2233.4455)"; the address is in the brackets.
            m = re.search(r"^Device ID: .*\(([0-9a-fA-F.]{14})\)", part, re.M)
            chassis = mac(m.group(1)) if m else None
        if not chassis:
            continue
        idx = ports.index(local) + 1
        out.append({"chassis_id": chassis.upper(), "is_wired": True, "local_port_idx": idx,
                    "local_port_name": f"Port {idx}", "port_descr": "",
                    "port_id": iface.group(2).strip(),
                    "system_name": device.group(1)})
    return out


def lldp_neighbours(text, ports):
    """The inform's lldp_table from `show lldp neighbors detail`.

    The record of each neighbour starts with "Local Interface:" and names the chassis with "System Name" and
    "System Description"; the MAC is in the "Chassis ID" line as "MAC Address" on a Catalyst 3750.

    This switch answers "% LLDP is not enabled": the function then returns an empty list, and the caller
    keeps the CDP neighbours.
    """
    out = []
    for part in re.split(r"^Local Interface: *", text, flags=re.M)[1:]:
        local = long_name(part.split(None, 1)[0].strip())
        if local not in ports:
            continue
        chassis = re.search(r"Chassis ID: (.*)$", part, re.M)
        if not chassis:
            continue
        address = mac(chassis.group(1).strip())
        if not address:
            continue
        idx = ports.index(local) + 1
        out.append({"chassis_id": address.upper(), "is_wired": True, "local_port_idx": idx,
                    "local_port_name": f"Port {idx}", "port_descr": "",
                    "port_id": (re.search(r"Port ID: (.*)$", part, re.M) or [None, ""])[1].strip(),
                    "system_name": (re.search(r"System Name: (.*)$", part, re.M) or [None, ""])[1].strip()})
    return out


def long_name(short):
    """'Gi1/0/1' -> 'GigabitEthernet1/0/1', 'Po1' -> 'Port-channel1'. IOS 12.2 accepts either.

    Only the short forms are converted: a name that is already long ("GigabitEthernet1/0/1") is left as it is.
    """
    s = str(short).strip()
    for full, short_ in (("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("TenGigabitEthernet", "Te"),
                          ("Port-channel", "Po")):
        if s.startswith(full):
            return s
    for short_, full in (("Gi", "GigabitEthernet"), ("Fa", "FastEthernet"), ("Te", "TenGigabitEthernet"),
                          ("Po", "Port-channel")):
        if s.startswith(short_):
            return full + s[len(short_):]
    return s


def short_name(long):
    """'GigabitEthernet1/0/1' -> 'Gi1/0/1'."""
    s = str(long).strip()
    for full, short_ in (("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("TenGigabitEthernet", "Te"),
                          ("Port-channel", "Po")):
        if s.startswith(full):
            return short_ + s[len(full):]
    return s


# --- show spanning-tree -----------------------------------------------------------------------------------------

# IOS 12.2 writes the role in short and the state in short: "Desg FWD", "Root FWD", "Altn BLK", "Back BLK".
STATES = {"FWD": "forwarding", "LRN": "learning", "BLK": "discarding", "LIS": "discarding", "BKN": "discarding",
          "DIS": "disabled"}
ROLES = {"Root": "root", "Desg": "designated", "Altn": "alternate", "Back": "backup", "Mstr": "master",
         "Disb": "disabled"}
RANK = {"discarding": 0, "learning": 1, "forwarding": 2, "disabled": 3}


def spanning_tree(text):
    """({port: {stp_role, stp_state, stp_pathcost, stp_edge_port}}, protocol) from `show spanning-tree`.

    IOS 12.2 prints one block per VLAN (PVST) or per instance (MST), each with its own protocol line
    ("ieee", "rstp" or "mst"), under a heading of the form "VLAN0001". A port appears in every block; the one
    that forwards least wins, so a port blocked in any VLAN shows blocked. The protocol is the one the blocks
    agree on.
    """
    found, protocols = {}, set()
    for block in re.split(r"^VLAN\d+\s*$", text, flags=re.M)[1:]:
        block = re.split(r"^VLAN\d+\s*$", block, flags=re.M)[0]
        p = re.search(r"Spanning tree enabled protocol (\S+)", block)
        if p:
            protocols.add(p.group(1).lower())
        for line in block.splitlines():
            m = re.match(rf"^({SHORT}|{CHANNEL})\s+(\w+)\s+(\w+)\*?\s+(\d+)\s+(\d+)\.(\d+)\s*(.*)$", line.strip())
            if not m:
                continue
            port, role, state, cost, prio, nbr, kind = m.groups()
            found.setdefault(long_name(port), []).append({
                "stp_role": ROLES.get(role, role.lower()),
                "stp_state": STATES.get(state, "discarding"),
                "stp_pathcost": int(cost),
                "stp_edge_port": "Edge" in kind.split()})
    out = {}
    for name, entries in found.items():
        out[name] = min(entries, key=lambda e: RANK.get(e["stp_state"], 9))
    protocol = "mst" if "mst" in protocols else "rapid-pvst" if "rstp" in protocols else \
        "pvst" if "ieee" in protocols else ""
    return out, protocol


def stp_priority(text):
    """The switch's own bridge priority from `show spanning-tree`, or None.

    The line is "  Bridge ID  Priority    32769  (priority 32768 sys-id-ext 1)": the number is the priority
    with the system ID extension added, and the brackets say what the operator set. The value the controller
    compares is the one in the brackets: that is what a config would change.
    """
    m = re.search(r"Bridge ID\s+Priority\s+(\d+)\s+\(priority\s+(\d+)\s+sys-id-ext", text)
    if m:
        return int(m.group(2))
    m = re.search(r"Bridge ID\s+Priority\s+(\d+)", text)
    return int(m.group(1)) if m else None


# --- show vlan brief ---------------------------------------------------------------------------------------------

def vlans(text):
    """({VLAN id: name}, {VLAN id: [port names]}) from `show vlan brief`.

    The port list wraps over several lines, each continuing the last VLAN's list. The columns are padded, so
    the name is the second field and the status the third; a VLAN whose status is "act/unsup" (the media
    types IOS keeps) has no ports.
    """
    names, ports, vid = {}, {}, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("VLAN Name") or line.lstrip().startswith("----"):
            continue
        m = re.match(r"^(\d{1,4})\s+(\S+)\s+(\S+)\s*(.*)$", line.rstrip())
        if m and not line.startswith(" "):
            vid, name, status, rest = int(m.group(1)), m.group(2), m.group(3), m.group(4)
            names[vid] = name
            ports.setdefault(vid, [])
            if rest.strip():
                ports[vid] += [p.strip() for p in rest.split(",") if re.fullmatch(PORT, p.strip())]
            continue
        if vid is not None and line.startswith(" "):
            for p in line.split(","):
                p = p.strip()
                if re.fullmatch(PORT, p):
                    ports[vid].append(p)
    if not names:
        raise ParseError("show vlan brief: no VLANs in the answer")
    return names, ports


# --- show processes cpu ------------------------------------------------------------------------------------------

def cpu(text):
    """The CPU load in percent from `show processes cpu`: the five-second figure.

    IOS 12.2 writes "CPU utilization for five seconds: 4%/0%; one minute: 5%; five minutes: 5%". The second
    number of the first pair is the time spent at the interrupt level, which is part of the total.
    """
    m = re.search(r"CPU utilization for five seconds:\s*(\d+)%/(?:(\d+)%)?", text)
    if not m:
        return None
    return int(m.group(1))


def memory(text):
    """(used bytes, free bytes) from `show memory statistics`.

    The real output of this image is a table of pools:
        Processor    406A260    71109792    32002164    39107628    37354216    16768896
              I/O    6400000    12582912     8687076     3895836     3859508     3893808
    The "Processor" row is the switch's memory: the Used column is what it uses, the Free column what is left.
    """
    used = free = None
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5 or f[0].lower() != "processor":
            continue
        used, free = _int(f[3]), _int(f[4])
        break
    if used is None:
        m = re.search(r"Total memory used.*?(\d+) bytes", text, re.I)
        used = int(m.group(1)) if m else None
        m = re.search(r"Total memory available.*?(\d+) bytes", text, re.I)
        free = int(m.group(1)) if m else None
    return used, free


# --- show environment all ----------------------------------------------------------------------------------------

def environment(text):
    """{has_temperature, general_temperature, overheating, has_fan, fan_level} from `show env all`.

    `show env all` is invalid input on this image (the IPBASEK9 has no environment sensor), so this parser is
    called with an answer that is not the answer: it then reports no temperature and no fan, and the inform
    says nothing about them. IOS 12.2 writes "TEMPERATURE is OK", "Temperature Value: 33 Degree Celsius" and
    "Temperature State: GREEN"; the fans are "FAN 1 is OK" or "FAN is OK". A RED state means the switch is hot.
    """
    out = {"has_temperature": False, "general_temperature": None, "overheating": False,
           "has_fan": False, "fan_level": None}
    m = re.search(r"Temperature Value:\s*(-?\d+)\s*Degree Celsius", text, re.I)
    if m:
        out["has_temperature"] = True
        out["general_temperature"] = int(m.group(1))
    m = re.search(r"Temperature State:\s*(\S+)", text, re.I)
    if m and m.group(1).upper() in ("RED", "CRITICAL"):
        out["overheating"] = True
    fans = re.findall(r"^FAN(?:\s+(\d+))?\s+is\s+(\S+)", text, re.M | re.I)
    if fans:
        out["has_fan"] = True
        bad = any(state.lower() not in ("ok", "not present") for _, state in fans)
        out["fan_level"] = 0 if bad else None
    return out


# --- show etherchannel summary -----------------------------------------------------------------------------------

def channels(text):
    """{port-channel: [member ports]} from `show etherchannel summary`, all by their long names.

    One line per channel, "1      Po1(SU)         LACP      Gi1/0/1(P)     Gi1/0/2(P)", with the flags of the channel
    and of each member in brackets; a long member list goes on in the next line.
    """
    out, members = {}, None
    for line in text.splitlines():
        m = re.match(rf"\s*\d+\s+({CHANNEL})\(\w+\)", line)
        if m:
            members = out.setdefault(long_name(m.group(1)), [])
        elif not line.startswith(" "):
            members = None
        if members is not None:
            members += [long_name(p) for p in re.findall(rf"({PORT})\(\w+\)", line)]
    return out


# --- show version -----------------------------------------------------------------------------------------------

def version(text):
    """(uptime in seconds, version string) from `show version`.

    IOS 12.2 writes "uptime is 39 weeks, 4 days, 16 hours, 18 minutes" and
    "Cisco IOS Software, C3750 Software (C3750-IPBASEK9-M), Version 12.2(55)SE4, RELEASE SOFTWARE (fc1)".
    The hostname is in the line "SW3750 uptime is ...".
    """
    up = None
    m = re.search(r"uptime is (.+)", text)
    if m:
        size = {"week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1}
        up = sum(int(n) * size[u] for n, u in re.findall(r"(\d+)\s+(week|day|hour|minute|second)", m.group(1))) or None
    m = re.search(r"Version ([^,\s]+),", text)
    return up, (m.group(1) if m else "")


def base_mac(text):
    """The switch's own MAC address from `show version`."""
    m = re.search(r"Base ethernet MAC Address\s*:\s*([0-9a-f:.]+)", text, re.I)
    return mac(m.group(1)) if m else None


# --- show running-config ----------------------------------------------------------------------------------------

def running_interfaces(text):
    """{interface name: {lines}} from `show running-config`: the lines of each interface block.

    The block's lines are the ones indented under it. A line the agent never writes is kept, so the caller can
    see what the switch runs.
    """
    out, current = {}, None
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("!"):
            continue
        if not line.startswith((" ", "\t")):
            m = re.match(r"^interface (\S+)", line.strip())
            if m:
                current = m.group(1)
                out.setdefault(current, [])
            else:
                current = None
            continue
        if current:
            out[current].append(line.strip())
    return out
