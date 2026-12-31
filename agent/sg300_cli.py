"""What a Cisco 300 series switch says: pure functions of its output (docs/sg300.md).

The parsers read the output of the commands in `SHOW` (agent/sg300.py). Nothing here talks to a switch, so all of it
is tested without hardware.

The forms are the ones in Cisco's own documentation: the *CLI Reference Guide for Cisco 300 Series Switches*
(78-20269-01, release 1.1) for the commands and their output, and the *Cisco 300 Series Managed Switches
Administration Guide* (release 1.4) for what a port's settings mean. A Cisco SG300-10PP on firmware 1.4.11.4
answers as these do; see docs/sg300.md for what was read where.
"""

import re


# The names the switch gives its own ports in its messages, and the ones a port may be called in a config.
NAME = re.compile(r"^(gi|gigabitethernet|te|fa|fastethernet)(\d+)$", re.I)

# The speeds the switch reports, in Mbit/s.
SPEEDS = {"10": 10, "100": 100, "1000": 1000, "10G": 10000, "2500": 2500}


class SwitchError(ValueError):
    """The switch answered something this backend does not know how to read."""


def port_number(name):
    """The number of a port the switch names, or None when the name is not a port."""
    m = NAME.match((name or "").strip())
    return int(m[2]) if m else None


def port_name(number, long=False):
    """The switch's own name of a port number: gi1, gi2, ...

    With `long`, the name the switch uses in the commands that take a port: "gigabitethernet 2". The
    capture of `show interfaces counters` used that form, and the switch does not take the short one
    there ("show interfaces counters gi2" is refused).
    """
    return f"gigabitethernet {number}" if long else f"gi{number}"


def expand_ports(spec):
    """The port numbers of a list like "1-8,10" or "auto", in the switch's order. Raises ValueError."""
    if spec.strip().lower() == "auto":
        return []
    out = set()
    for part in spec.split(","):
        m = re.fullmatch(r"(\d{1,2})(?:-(\d{1,2}))?", part.strip())
        if not m:
            raise ValueError(f"{part.strip()!r} is not a port or a rising range such as 1-8")
        lo, hi = int(m[1]), int(m[2] or m[1])
        if not 1 <= lo <= hi:
            raise ValueError(f"{part.strip()!r} is not a rising range of ports")
        out.update(range(lo, hi + 1))
    return sorted(out)


# --- show interfaces status -----------------------------------------------------------------------------------

def interfaces_status(text):
    """{port number: what `show interfaces status` says of it}.

    The measured output (an SG300-10PP on firmware 1.4.11.4) puts the table's heading over two lines:

        Port     Type         Duplex  Speed Neg      ctrl State       Pressure Mode
        gi1      1G-Copper      --      --     --     --  Down           --     --

    and the columns are: Port, Type, Duplex, Speed, Neg (auto-negotiation), Flow ctrl, Link State,
    Back Pressure, Mdix Mode. A port that is down shows "--" for the negotiated values.

    The PoE table that follows the ports (Po1, Po2, ...) is the switch's own internal power port and is not a port:
    it is left out.
    """
    out = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not re.match(r"^\s*(Port|Ch)\s+Type\s+Duplex", line, re.I):
            i += 1
            continue
        i += 1
        while i < len(lines) and re.match(r"^[\s-]+$", lines[i]):
            i += 1
        while i < len(lines):
            row = lines[i]
            i += 1
            if not row.strip():
                break
            f = row.split()
            if len(f) < 7:
                continue
            name = f[0]
            if re.fullmatch(r"Po\d+", name):
                break          # the second table starts: the internal PoE port is not a switch port
            number = port_number(name)
            if number is None:
                continue
            duplex, speed, neg, flow, state = f[2], f[3], f[4], f[5], f[6]
            out[number] = {
                "up": state.lower() == "up",
                "enabled": state.lower() != "disabled",
                "speed": SPEEDS.get(speed, 0),
                "full": duplex.lower() == "full",
                "autoneg": neg.lower() == "enabled",
                "flowctrl": flow.lower() == "on",
                "name": name,
            }
    if not out:
        raise SwitchError("show interfaces status: no ports in the answer")
    return out


def descriptions(text):
    """{port number: the description on the port} from the running config's port blocks.

    This firmware has no `show interfaces description` (the command is not in the 300 series' CLI reference for
    it, and the capture of it is a "% Invalid input"), so the descriptions are read from the running config's
    "description" lines instead. The parser takes the blocks of `show running-config`.
    """
    out = {}
    for number, entry in running_config(text).ports.items():
        if entry.get("name"):
            out[number] = entry["name"]
    return out


# --- show interfaces counters ---------------------------------------------------------------------------------

# The counters a port's table holds. The In and Out tables have the same four columns.
COUNTER_FIELDS = {
    "rx": ("rx_packets", "rx_multicast", "rx_broadcast", "rx_bytes"),
    "tx": ("tx_packets", "tx_multicast", "tx_broadcast", "tx_bytes"),
}


def counters(text):
    """{port number: the counters of the port} from `show interfaces counters giN`.

    The measured output has two tables (in and out) and a list of error counters. The port's name is on the row of
    the table, not in its heading.

    The last column (the octets) is wrapped by the switch onto a second line when it does not fit:

        gi2         3141634923    15625574     48345938   206945242310
                                                          7

    so the row is read as the numbers that follow the port name, with the wrapped remainder appended to the last
    of them.

    Only the counters the switch reports are returned; a counter that is not there is left out, not made up as zero.
    """
    out = {}
    counts = {}
    number = None
    for direction in ("rx", "tx"):
        fields = COUNTER_FIELDS[direction]
        head = re.search(rf"Port\s+{'In' if direction == 'rx' else 'Out'}UcastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}McastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}BcastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}Octets", text)
        if not head:
            continue
        row = _counter_row(text, head.end())
        if row is None:
            continue
        name, values = row
        if number is None:
            number = port_number(name)
            if number is None:
                break
        counts.update(dict(zip(fields, values)))
    if number is None:
        raise SwitchError("show interfaces counters: no port in the answer")
    for label, key in (("FCS Errors", "rx_errors"), ("Alignment Errors", "rx_alignment_errors"),
                       ("Single Collision Frames", "rx_single_collisions"),
                       ("Multiple Collision Frames", "rx_multiple_collisions"),
                       ("Late Collisions", "rx_late_collisions"), ("Excessive Collisions", "rx_excessive_collisions"),
                       ("Carrier Sense Errors", "rx_carrier_errors"), ("Oversize Packets", "rx_oversize"),
                       ("Internal MAC Rx Errors", "rx_mac_errors"), ("Symbol Errors", "rx_symbol_errors")):
        m = re.search(rf"^{re.escape(label)}:\s*(\d+)", text, re.M)
        if m:
            counts[key] = int(m[1])
    out[number] = counts
    return out


def _counter_row(text, start):
    """The port name and the four numbers of the first counter row after `start`.

    The last number may be wrapped onto the next line: the row then ends with a line that holds only digits.
    """
    lines = text[start:].splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or re.fullmatch(r"[\s-]+", lines[i])):
        i += 1
    if i >= len(lines):
        return None
    f = lines[i].split()
    if len(f) < 5 or not all(x.isdigit() for x in f[1:5]):
        return None
    values = [int(x) for x in f[1:5]]
    # The wrapped octets: the next line holds only the rest of the last number.
    if i + 1 < len(lines):
        rest = lines[i + 1].split()
        if rest and all(x.isdigit() for x in rest) and len(rest) == 1:
            values[-1] = values[-1] * 10 ** len(rest[0]) + int(rest[0])
    return f[0], values


def counters_all(text):
    """{port number: the counters of the port} from `show interfaces counters` (all the ports at once).

    The measured output has four tables: the ports' in and out counters, then the PoE channels' in and out
    counters. The PoE channel tables are not read: they are the switch's own internal power ports.

    The octets column is wrapped onto a second line, as in the per-port form.
    """
    out = {}
    for direction in ("rx", "tx"):
        fields = COUNTER_FIELDS[direction]
        head = re.search(rf"Port\s+{'In' if direction == 'rx' else 'Out'}UcastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}McastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}BcastPkts\s+"
                         rf"{'In' if direction == 'rx' else 'Out'}Octets", text)
        if not head:
            continue
        for name, values in _counter_rows(text, head.end()):
            number = port_number(name)
            if number is None:
                continue
            out.setdefault(number, {}).update(dict(zip(fields, values)))
    if not out:
        raise SwitchError("show interfaces counters: no ports in the answer")
    return out


def _counter_rows(text, start):
    """The port name and the four numbers of every counter row after `start`."""
    lines = text[start:].splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or re.fullmatch(r"[\s-]+", line):
            i += 1
            continue
        f = line.split()
        if len(f) < 5 or not all(x.isdigit() for x in f[1:5]):
            break
        values = [int(x) for x in f[1:5]]
        if i + 1 < len(lines):
            rest = lines[i + 1].split()
            if rest and len(rest) == 1 and rest[0].isdigit():
                values[-1] = values[-1] * 10 ** len(rest[0]) + int(rest[0])
                i += 1
        yield f[0], values
        i += 1


# --- show mac address-table -----------------------------------------------------------------------------------

def mac_table(text):
    """{port number: [MAC entries]} from `show mac address-table`.

    The measured output has the columns: Vlan, Mac Address, Port, Type. The port may be a port name, "0" (the
    switch itself, whose entry has the Type "self"), a port-channel name, or a number for a VLAN that the switch
    allocated for a routed port.

    The header is followed by an empty line and then a dashed rule: the rows start after both.
    """
    out = {}
    head = re.search(r"^\s*Vlan\s+Mac Address\s+Port\s+Type\s*$", text, re.M | re.I)
    if not head:
        raise SwitchError("show mac address-table: no table in the answer")
    for line in _rows(text, head.end()):
        f = line.split()
        if len(f) < 3:
            continue
        vlan, mac, where = f[0], f[1].lower(), f[2]
        kind = f[3].lower() if len(f) > 3 else "dynamic"
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            continue
        number = port_number(where)
        if number is None:
            continue        # the switch itself, a port-channel, or an internal VLAN
        out.setdefault(number, []).append({"mac": mac, "vlan": int(vlan) if vlan.isdigit() else 1,
                                           "static": kind.startswith("static"), "age": 0})
    return out


def _rows(text, start=0):
    """The lines of a table that follow a header at `start`: the blank lines and the dashed rule are skipped."""
    for line in text[start:].splitlines():
        if not line.strip():
            continue
        if re.fullmatch(r"[\s-]+", line):
            continue
        yield line


# --- show lldp neighbors --------------------------------------------------------------------------------------

def lldp_neighbours(text, ports):
    """The inform's lldp_table from `show lldp neighbors`.

    The measured output has the columns: Port, Device ID, Port ID, System Name, Capabilities, TTL. The Device ID is
    the neighbour's chassis MAC address, which is what UniFi draws the topology from. The Port ID is what the
    neighbour calls its own port (an AP's LLDP port id is a short name like "xAbCdE").
    """
    out = []
    head = re.search(r"^\s*Port\s+Device ID\s+Port ID\s+System Name\s+Capabilities\s+TTL\s*$", text, re.M | re.I)
    if not head:
        return out
    for line in _rows(text, head.end()):
        f = line.split()
        if len(f) < 4:
            continue
        number = port_number(f[0])
        if number is None or number not in ports:
            continue
        device, port_id = f[1], f[2]
        if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", device):
            continue
        out.append({"chassis_id": device.lower(), "is_wired": True, "local_port_idx": number,
                    "local_port_name": f"Port {number}", "port_id": port_id, "port_descr": ""})
    return out


# --- show vlan ------------------------------------------------------------------------------------------------

def vlans(text):
    """({VLAN id: its name}, {VLAN id: the ports in it}) from `show vlan`.

    The measured output (an SG300-10PP on firmware 1.4.11.4) is a row-per-VLAN table:

        Vlan       Name           Tagged Ports      UnTagged Ports      Created by
        ---- ----------------- ------------------ ------------------ ----------------
          1           1                               gi1-10,Po1-8           V
         20       Public          gi1-2,gi4-10                              S

    The columns are: VLAN, Name, Tagged Ports, UnTagged Ports, Created by. A VLAN with no tagged ports has an
    empty cell for them. The untagged ports of VLAN 1 are the PoE channels as well ("gi1-10,Po1-8"); the PoE
    channels are not ports and are left out.

    The columns are cut at the places the heading names them, so a VLAN whose name is longer than the column
    does not shift the port lists.
    """
    out = {}
    head = re.search(r"^\s*Vlan\s+Name\s+Tagged Ports\s+UnTagged Ports", text, re.M | re.I)
    if not head:
        raise SwitchError("show vlan: no VLANs in the answer")
    # The places of the columns, in the whole heading line: the match above stops at the last column it names.
    line = next(l for l in text.splitlines() if l.strip().startswith("Vlan"))
    starts = []
    for name in ("Vlan", "Name", "Tagged Ports", "UnTagged Ports", "Created by"):
        m = re.search(re.escape(name), line)
        if m:
            starts.append(m.start())
    for row in _rows(text, head.end()):
        f = row.split()
        if len(f) < 2 or not f[0].isdigit():
            continue
        number = int(f[0])
        cells = _cells(row, starts)
        out[number] = {"name": cells[1] if len(cells) > 1 else "", "ports": set(), "tagged": set()}
        out[number]["tagged"] = _port_list(cells[2] if len(cells) > 2 else "")
        out[number]["ports"] = _port_list(cells[3] if len(cells) > 3 else "")
    return out


def _cells(row, starts):
    """The cells of a row, cut at the places the heading's columns start.

    The heading is centred over each column and the values are left-aligned in it, so a value may start a
    little before its own column and run into the next one. Each value is therefore given to the column it
    starts in: the last column whose place is not after the value's own, with a slack of two characters for
    the centring of the heading.
    """
    out = [""] * len(starts)
    for match in re.finditer(r"\S+(?: \S+)*?(?=\s{2,}|\s*$)", row):
        place = match.start()
        column = 0
        for i, start in enumerate(starts):
            if start <= place + 2:
                column = i
            else:
                break
        out[column] = (out[column] + " " + match.group()).strip() if out[column] else match.group()
    return out


def _port_list(text):
    """The port numbers of a "Ports" entry: "gi1-2,gi5" or "gi1,gi3-4".

    The PoE channels ("Po1-8") are the switch's own internal power ports and are not ports: they are left out.
    """
    out = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(gi|gigabitethernet|po|port-channel)(\d+)(?:-(\d+))?", part, re.I)
        if not m:
            continue
        lo, hi = int(m[2]), int(m[3] or m[2])
        if m[1].lower() in ("po",):
            continue
        out.update(range(lo, hi + 1))
    return out


def natives(table):
    """{port: the VLAN it sends untagged} from the `show vlan` table.

    The untagged VLAN of a port is the one it sends untagged, and `show vlan` says so: the "UnTagged Ports"
    column of a VLAN holds the ports that are in it untagged. A port that is in no VLAN untagged has no
    untagged VLAN at all, and a port in two of them is a general port: the first (the lowest VLAN) is taken,
    because a port that sends two VLANs untagged is one the switch treats as a general port already.

    This is where the native VLAN of a port comes from when the running config does not say it: a 300 series
    switch writes `switchport trunk native vlan N` only when N is not the default, so the running config of a
    switch whose ports all carry VLAN 1 untagged says nothing about their native VLAN at all.
    """
    out = {}
    for vid, entry in sorted(table.items()):
        for number in entry.get("ports") or ():
            # The lowest VLAN wins: the switch lists the VLANs in the order it knows them.
            out.setdefault(number, vid)
    return out


# --- show power inline ----------------------------------------------------------------------------------------

def poe(text):
    """({port number: what `show power inline` says of it}, the switch's nominal power in W, the power it draws in W)
    from `show power inline`.

    The measured output has two tables. The first is the switch's own power:

        Unit  Power  Nominal Power   Consumed Power   Usage Threshold   Traps   Temp (C)
        ---- ------- ------------- ------------------ --------------- --------- --------
          1     On      62 Watts       4 Watts (6%)          95         Disable     56

    The second is per port:

          Port      Powered Device         State          Status    Priority   Class
        -------- -------------------- ----------------- ------------ -------- ---------
          gi1                               Auto        Searching     low     class4
          gi2                               Auto            On        low     class3

    The State column says whether the port may supply power (Auto) or may not (Never). The Status column says
    whether it does (On) or not (Searching, Off, Fault). The Class is the class of the device ("class3"): a port
    that is searching reports the class it would give.

    The "Powered Device" column is empty when nothing is plugged in, so the row is cut at the places the heading
    names the columns, not at the spaces: the values are right-aligned in their columns.
    """
    nominal, consumed, ports = None, None, {}
    unit = re.search(r"^Unit\s+Power\s+Nominal Power", text, re.M)
    if unit:
        for line in text[unit.start():].splitlines()[1:]:
            if re.fullmatch(r"[\s-]+", line) or not line.strip():
                continue
            f = re.split(r"\s{2,}", line.strip())
            if len(f) >= 3 and f[0].isdigit():
                watts = re.match(r"(\d+(?:\.\d+)?)\s*Watts", f[2])
                if watts:
                    nominal = float(watts[1])
                if len(f) >= 4:
                    watts = re.match(r"(\d+(?:\.\d+)?)\s*Watts", f[3])
                    if watts:
                        consumed = float(watts[1])
                break
    head = re.search(r"^\s*Port\s+Powered Device\s+State\s+Status\s+Priority\s+Class\s*$", text, re.M)
    if head:
        # The places of the columns, in the heading line itself: the match above starts at the blank lines
        # before it, which would move every place.
        line = next(l for l in text.splitlines() if l.strip().startswith("Port") and "Powered Device" in l)
        starts = _column_starts(line, ("Port", "Powered Device", "State", "Status", "Priority", "Class"))
        for row in _rows(text, head.end()):
            cells = _cells(row, starts)
            if len(cells) < 5:
                continue
            number = port_number(cells[0])
            if number is None:
                continue
            device, state, status, priority, klass = cells[1], cells[2], cells[3], cells[4], cells[5] if len(cells) > 5 else ""
            ports[number] = {
                "enabled": state.lower() == "auto",
                "powered": status.lower() == "on",
                "priority": priority.lower(),
                "class": klass.lower() if klass else "",
                "device": device,
            }
    if not ports and nominal is None:
        raise SwitchError("show power inline: nothing in the answer")
    return ports, nominal, consumed


def _column_starts(line, names):
    """Where each named column of a heading starts."""
    out = []
    for name in names:
        m = re.search(re.escape(name), line)
        if m:
            out.append(m.start())
    return out


# --- show system, show cpu utilization ------------------------------------------------------------------------

def uptime(text):
    """The switch's uptime in seconds from `show system`, or None.

    The measured line reads "System Up Time (days,hour:min:sec):       277,16:26:57": the days, then the hours,
    the minutes and the seconds.
    """
    m = re.search(r"System Up Time[^)]*\):\s*(\d+),(\d+):(\d+):(\d+)", text)
    if m:
        days, hours, minutes, seconds = (int(m[1]), int(m[2]), int(m[3]), int(m[4]))
    else:
        m = re.search(r"uptime is (?:(\d+)\s*days?,?\s*)?(\d+):(\d+):(\d+)", text, re.I)
        if not m:
            return None
        days, hours, minutes, seconds = (int(m[1] or 0), int(m[2]), int(m[3]), int(m[4]))
    total = days * 86400 + hours * 3600 + minutes * 60 + seconds
    return total or None


def chassis_mac(text):
    """The MAC the switch gives its neighbours over LLDP, in lower case: the `System MAC Address` of `show system`.

    None when the answer has none, or one that is not six bytes: the controller is never given a made-up MAC.
    """
    m = re.search(r"^System MAC Address:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*$", text, re.M)
    return m[1].lower() if m else None


def cpu_utilization(text):
    """The switch's CPU load in percent from `show cpu utilization`.

    The measured output:

        CPU utilization
        ---------------
        five seconds: 53%; one minute: 35%; five minutes: 8%
    """
    m = re.search(r"five seconds:\s*(\d+)%", text)
    if not m:
        return None
    return int(m[1])


# --- show running-config --------------------------------------------------------------------------------------

class RunningConfig:
    """What `show running-config` says of the switch: its VLANs and its ports."""

    def __init__(self):
        self.vlans = {}         # {VLAN id: its name}
        self.ports = {}         # {port number: {mode, native, tagged, untagged, name, shutdown, ...}}
        self.management = []    # [(VLAN id, the address on it)]
        self.gateway = None
        self.stp = None         # the spanning tree's mode, when the config names one
        self.priority = None    # the bridge priority
        self.poe_limit = {}     # {port number: the power limit in mW}
        self.poe_priority = {}  # {port number: the priority}
        self.poe_enabled = {}   # {port number: whether the port may supply power}


def running_config(text):
    """The switch's own configuration, read from `show running-config`.

    The measured output (an SG300-10PP on firmware 1.4.11.4) writes its VLANs as a "vlan database" block that
    only lists the ids, and gives every VLAN its own "interface vlan N" block with the name and the address:

        vlan database
        vlan 10,20,30,40
        exit
        ...
        interface vlan 1
         ip address 192.0.2.10 255.255.255.224
         no ip address dhcp
        !
        interface vlan 10
         name Private
        !
        interface gigabitethernet1
         switchport trunk allowed vlan add 20,30,40
         no cdp log mismatch native
        !

    A port's block says the mode ("switchport mode trunk"), the VLANs it carries
    ("switchport trunk allowed vlan add 20,30,40"), the untagged one ("switchport trunk native vlan 10"), its
    description and whether it is shut. A port with no mode line is a trunk: that is what a 300 series switch does
    with a port that is in no VLAN and has no mode line.
    """
    out = RunningConfig()
    lines = text.splitlines()
    i, in_vlan_db = 0, False
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if re.match(r"^vlan database\s*$", stripped, re.I):
            in_vlan_db = True
            i += 1
            continue
        if in_vlan_db:
            if re.match(r"^(exit|!)\s*$", stripped, re.I):
                in_vlan_db = False
                i += 1
                continue
            m = re.match(r"^vlan\s+([0-9,]+)\s*$", stripped, re.I)
            if m:
                for vid in m[1].split(","):
                    if vid.strip().isdigit():
                        out.vlans.setdefault(int(vid.strip()), "")
                i += 1
                continue
            i += 1
            continue
        m = re.match(r"^interface\s+gigabitethernet\s*(\d+)\s*$", stripped, re.I)
        if m:
            number = int(m[1])
            entry = out.ports.setdefault(number, {"mode": "trunk", "native": None, "tagged": set(),
                                                   "untagged": set(), "name": None, "shutdown": False,
                                                   "portfast": None, "guard_root": False})
            i += 1
            while i < len(lines):
                sub = lines[i].strip()
                i += 1
                if not sub or sub in ("exit", "!"):
                    break
                _port_line(entry, sub)
            continue
        m = re.match(r"^interface\s+vlan\s+(\d+)\s*$", stripped, re.I)
        if m:
            vid = int(m[1])
            out.vlans.setdefault(vid, "")
            i += 1
            while i < len(lines):
                sub = lines[i].strip()
                i += 1
                if not sub or sub in ("exit", "!"):
                    break
                m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", sub)
                if m:
                    out.management.append((vid, m[1]))
                m = re.match(r"^name\s+(.*)$", sub, re.I)
                if m:
                    out.vlans[vid] = m[1].strip().strip('"')
            continue
        m = re.match(r"^ip default-gateway\s+(\d+\.\d+\.\d+\.\d+)", stripped, re.I)
        if m:
            out.gateway = m[1]
        m = re.match(r"^spanning-tree\s+mode\s+(\w+)", stripped, re.I)
        if m:
            out.stp = m[1].lower()
        m = re.match(r"^spanning-tree\s+priority\s+(\d+)", stripped, re.I)
        if m:
            out.priority = int(m[1])
        i += 1
    return out


def _port_line(entry, line):
    """One line of a port's block in the running config."""
    m = re.match(r'^description\s+(.*)$', line, re.I)
    if m:
        entry["name"] = m[1].strip().strip('"') or None
        return
    m = re.match(r"^switchport mode (\w+)", line, re.I)
    if m:
        entry["mode"] = m[1].lower()
        return
    m = re.match(r"^switchport trunk native vlan (\d+)", line, re.I)
    if m:
        entry["native"] = int(m[1])
        return
    m = re.match(r"^switchport access vlan (\d+)", line, re.I)
    if m:
        entry["native"] = int(m[1])
        entry["mode"] = "access"
        entry["untagged"] = {int(m[1])}
        return
    m = re.match(r"^switchport (trunk|general) allowed vlan (add|remove) ([0-9,-]+)(\s+(tagged|untagged))?$", line, re.I)
    if m:
        kind, action, vlist, _, how = m.groups()
        vids = _vlan_list(vlist)
        if kind.lower() == "trunk":
            target = entry["tagged"]
            if action.lower() == "remove":
                target -= vids
            else:
                target |= vids
        else:
            if action.lower() == "remove":
                entry["tagged"] -= vids
                entry["untagged"] -= vids
            elif (how or "tagged").lower() == "untagged":
                entry["untagged"] |= vids
                entry["tagged"] -= vids
            else:
                entry["tagged"] |= vids
                entry["untagged"] -= vids
        return
    m = re.match(r"^power inline limit (\d+)", line, re.I)
    if m:
        entry["poe_limit"] = int(m[1])
        return
    m = re.match(r"^power inline priority (\w+)", line, re.I)
    if m:
        entry["poe_priority"] = m[1].lower()
        return
    if re.match(r"^power inline auto$", line, re.I):
        entry["poe"] = True
        return
    if re.match(r"^power inline never$", line, re.I):
        entry["poe"] = False
        return
    if re.match(r"^no power inline$", line, re.I):
        entry["poe"] = None
        return
    if re.match(r"^shutdown$", line, re.I):
        entry["shutdown"] = True
        return
    if re.match(r"^no shutdown$", line, re.I):
        entry["shutdown"] = False
        return
    if re.match(r"^spanning-tree portfast", line, re.I):
        entry["portfast"] = "auto" not in line.lower()
        return
    if re.match(r"^spanning-tree guard root", line, re.I):
        entry["guard_root"] = True
        return
    if re.match(r"^spanning-tree disable", line, re.I):
        entry["stp"] = False
        return
    m = re.match(r"^channel-group (\d+) mode", line, re.I)
    if m:
        entry["lag"] = int(m[1])
        return


def _vlan_list(text):
    """The VLAN numbers of a list like "20,30-40"."""
    out = set()
    for part in text.split(","):
        part = part.strip()
        m = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", part)
        if not m:
            continue
        lo, hi = int(m[1]), int(m[2] or m[1])
        out.update(range(lo, hi + 1))
    return out
