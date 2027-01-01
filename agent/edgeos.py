"""EdgeOS backend: an EdgeRouter Lite presented to the controller as a UniFi gateway (UXG).

  read     over SSH, key authentication only, and only the commands on the allow-list below. The output
           comes from the EdgeRouter's own `show` commands and from a few reads of /proc and /sys
  model    UXG, the UniFi Gateway Lite: a UniFi OS gateway, which the 10.6.x controller provisions with the
           "udapi" config format. The USG (UGW3) would also be accepted, but 10.6.x is the last line that
           supports it (docs/edgeos.md)
  ports    the UXG numbers its ports the other way round from the USG: eth0 is the LAN and eth1 the WAN.
           The EdgeRouter's eth0 is its WAN and eth1 its LAN, so the two are swapped in the port table
  write    only when the operator turns it on. Every feature sits behind its own flag and every flag is off by
           default; the push is a dry run until EDGEOS_APPLY=1. The change is made in one commit-confirm
           transaction and is undone by the router itself unless the agent verifies the router and confirms
           (agent/edgeos_apply.py). The agent only ever touches its own objects: the rules from 5000 up with
           the `dragoman:` tag (agent/edgeos_own.py). The WAN's addressing, the management access, the
           management VLAN's DHCP scope and the default route are never changed (agent/edgeos_guard.py).

The EdgeRouter is the operator's only router and the network's WAN edge, so the module refuses anything but a read
**unless the operator turned the write path on**: the command allow-list is checked in the code that sends the
command, not only in the caller. The parsers are in edgeos_parse.py; the tests are in tests/test_edgeos.py,
tests/test_edgeos_write.py and the recorded-transcript fake is in tests/emulator/edgeos.py.
"""

import asyncio
import json
import logging
import os
import re
import time

import asyncssh

import edgeos_access as access_
import edgeos_apply as apply_
import edgeos_cfg as cfg_
import edgeos_drift as drift_
import edgeos_flags as flags_
import edgeos_guard as guard
import edgeos_live as live
import edgeos_own as edgeos_own
import edgeos_parse as parse
import edgeos_plan as plan_
import edgeos_record as record_
import edgeos_seed as seed
import edgeos_translate as translate_
import pin
from backend import Backend
from polled import STALE_MAX

log = logging.getLogger("dragoman.edgeos")

SSH_TIMEOUT = 30          # seconds for the connection and the login
COMMAND_TIMEOUT = 30      # seconds one command, or one file, may take before the read is given up
READ_TIMEOUT = 120        # seconds a whole reading may take: the connection, every command, every file
READ_EVERY = 30           # seconds between readings
MAX_OUTPUT = 4 * 1024 * 1024    # characters of one command

# The only commands this module may send. Every one of them is a read: a `show`, or a read of a file in
# /proc or /sys. A command that is not on this list is refused before it reaches the router, and the refusal
# is logged. The list is a whitelist on purpose: this is the network's only router.
OP_WRAPPER = "/opt/vyatta/bin/vyatta-op-cmd-wrapper"
ALLOWED = (
    "show version",
    "show system uptime",
    "show system memory",
    "show hardware cpu",
    "show interfaces",
    "show interfaces detail",
    "show interfaces ethernet eth0 physical",
    "show interfaces ethernet eth1 physical",
    "show interfaces ethernet eth2 physical",
    "show arp",
    "show dhcp leases",
    "show dhcp statistics",
    "show ip route",
    "show ubnt offload",
    # The running configuration. It is a read: it says what the router is configured to do, and
    # nothing about it changes the router. The seed and the drift check read it.
    "show configuration",
)
# The reads of /proc and /sys. These are files, not commands, and they are named in full so that nothing
# else can be read.
ALLOWED_FILES = (
    "/proc/net/dev",
    "/proc/meminfo",
    "/proc/loadavg",
    "/proc/cpuinfo",
    "/sys/class/thermal/thermal_zone0/temp",
)

# The commands the reading needs; the answer of any of these must be there.
NEEDED = (
    "show version",
    "show system uptime",
    "show system memory",
    "show interfaces detail",
    "show interfaces ethernet eth0 physical",
    "show interfaces ethernet eth1 physical",
    "show interfaces ethernet eth2 physical",
    "show ip route",
)

# The UXG model this backend presents (docs/edgeos.md).
MODEL = "UXG"
MODEL_DISPLAY = "Gateway Lite"
# The firmware the controller is told about, when the operator pins one.
FIRMWARE = os.environ.get("EDGEOS_FIRMWARE", "4.0.0")
# The udapi features and schema versions the gateway claims. The set is the prior art's (amd989/unifi-gateway,
# NOTICE); it says which config sections the controller sends, and the write path must re-check it against a
# real controller. Nothing here is a udapi feature the EdgeRouter has: the agent runs no udapi config plane.
#
# A controller sends the sections a device claims in `udapi_version.versionDetail`, so every section the
# agent's parser reads is named here. The schema numbers are the prior art's, except for the sections the
# captured UniFi OS gateway of 2026-12-24 carries its own number for (tests/fixtures/controller/
# udapi-net-cfg.json): `interfaces` 20, `firewall/filter` 3, `firewall/nat` 7, `routes/static` 1,
# `services/dhcpServers` 2, `services/dnsForwarder` 4, `vlans` 1. A number the agent cannot honour is
# left out rather than claimed: the agent does not run a udapi config plane, so it must not ask for a
# section it cannot read.
UDAPI_VERSION_DETAIL = {
    "interfaces": 20,
    "services/dhcpServers": 2,
    "services/dnsForwarder": 4,
    "vlans": 1,
    "routes/static": 1,
    "firewall/filter": 3,
    "firewall/nat": 7,
    "routes/tables": 1,
    "services/ntpClient": 1,
    "services/sshServer": 1,
    "services/systemLog": 1,
    "services/lldp": 1,
    "system/users": 1,
}
# The controller's media names by link speed (Mb/s): the prior art's table.
MEDIA_BY_SPEED = {10: "FE", 100: "FE", 1000: "GE", 2500: "2.5GE", 10000: "10GE"}

# The EdgeRouter's physical ports, in the order the agent presents them. The UXG's own numbering is eth0 for
# the LAN and eth1 for the WAN, so the EdgeRouter's eth0 (its WAN) is the UXG's eth1.
PORTS = (
    # (edgeos name, uxg name, role, uxg port_idx)
    ("eth0", "eth1", "wan", 2),
    ("eth1", "eth0", "lan", 1),
    ("eth2", "eth2", "lan", 3),
)


class CommandRefused(ValueError):
    """A command that is not on the allow-list, or that the router refused."""


class EdgeError(ValueError):
    """The router's answer is not what the parsers were written for."""


def check_command(command):
    """Raise CommandRefused unless `command` is on the allow-list. The check happens before the command is
    sent, so a command that would change the router never leaves the agent."""
    if command in ALLOWED:
        return command
    raise CommandRefused(f"not sent, as this backend only reads: {command[:80]!r}")


def check_file(path):
    """Raise CommandRefused unless `path` is one of the files this backend may read."""
    if path in ALLOWED_FILES:
        return path
    raise CommandRefused(f"not read, as this backend only reads the files on its list: {path[:80]!r}")


class Cli:
    """One login on the router, over SSH. The commands come from the allow-list."""

    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        # Found on the real router (2026-12-28): create_process() returns an interactive shell, which has no
        # run(); the reads go over one exec channel each, through EdgeOS's own operational-mode wrapper (a plain
        # `show version` is "command not found" in a non-interactive vbash).
        return self

    async def __aexit__(self, *exc):
        return None

    async def run(self, command):
        """The output of one read-only command. Raises CommandRefused for anything not on the allow-list, and
        TimeoutError when the router does not answer within COMMAND_TIMEOUT: a command that hangs must not stop
        the informs."""
        check_command(command)
        out = await asyncio.wait_for(
            self.conn.run(f"{OP_WRAPPER} {command}", check=False, encoding="utf-8", errors="replace"),
            COMMAND_TIMEOUT)
        text = out.stdout or ""
        if len(text) > MAX_OUTPUT:
            raise EdgeError(f"{command}: endless output")
        return text

    async def read_file(self, path):
        """The content of one file in /proc or /sys. TimeoutError when the router does not answer within
        COMMAND_TIMEOUT."""
        check_file(path)
        out = await asyncio.wait_for(self.conn.run(f"cat {path}", check=False, encoding="utf-8", errors="replace"),
                                     COMMAND_TIMEOUT)
        return out.stdout or ""


class EdgeOS:
    """The router's readings, taken over SSH.

    `session` is anything with the two coroutines the backend needs: run(command) and read_file(path). The
    recorded-transcript fake in tests/emulator/edgeos.py is one, so the parsers can be tested against the
    real output of this device without the device.
    """

    def __init__(self, session):
        self.session = session

    async def _ask(self, commands):
        out = {}
        for command in commands:
            out[command] = await self.session.run(command)
        return out

    async def read(self):
        """Everything the inform needs, read now. Raises OSError or EdgeError when the router does not answer."""
        answers = await self._ask(ALLOWED)
        files = {}
        for path in ALLOWED_FILES:
            try:
                files[path] = await self.session.read_file(path)
            except TimeoutError:           # a router that stops answering is a failed read, not an empty file
                raise
            except Exception as exc:       # a file that is not there (no thermal zone) is not a failure
                log.debug("edgeos: %s not read (%s)", path, exc)
                files[path] = ""
        return answers, files


# --- the readings, as plain data -------------------------------------------------------------------------

def build(answers, files):
    """The whole reading, as plain data. Pure: the answer of each command in, the reading out."""
    detail = parse.interfaces_detail(answers["show interfaces detail"])
    # The VLAN ids: from /proc/net/dev, which names the VLAN interfaces (eth1.20 is VLAN 20). The
    # capture's `ip -d link` says the same thing, but that is a command and not on the allow-list,
    # while the file is.
    vlans = parse.net_dev(files.get("/proc/net/dev", ""))
    if not vlans:
        # The file was not readable: the interface names carry the ids as well.
        vlans = {name: int(name.rsplit(".", 1)[1]) for name in detail
                 if re.fullmatch(r"eth\d+\.\d+", name)}
    physical = {}
    for edgeos_name, _uxg, _role, _idx in PORTS:
        key = f"show interfaces ethernet {edgeos_name} physical"
        physical[edgeos_name] = parse.physical(answers[key], edgeos_name)

    brief = parse.interfaces_brief(answers["show interfaces"])
    arp = parse.arp(answers["show arp"])
    leases = parse.dhcp_leases(answers["show dhcp leases"])
    pool_stats = parse.dhcp_statistics(answers["show dhcp statistics"])
    version = parse.version(answers["show version"])
    memory = parse.memory(answers["show system memory"])
    up = parse.uptime(answers["show system uptime"])
    load = parse.load_average(answers["show system uptime"])
    routes = parse.routes(answers["show ip route"])
    offload = parse.offload(answers["show ubnt offload"])
    cpu = parse.hardware_cpu(answers["show hardware cpu"])
    # The CPU's own description, from the file under the CLI's feet.
    cpuinfo = parse.cpuinfo(files.get("/proc/cpuinfo", ""))
    # The thermal zone, if this device has one. The EdgeRouter Lite has none: the `cat` fails and
    # the reading says so, rather than the payload carrying a made-up temperature.
    thermal = parse.temperature(files.get("/sys/class/thermal/thermal_zone0/temp", ""))

    # The devices that are not interfaces of the router: the loopback and the internal queue.
    interfaces = {name: info for name, info in detail.items()
                  if name not in ("lo", "imq0") and not name.startswith("imq")}

    return {
        "version": version,
        "uptime": up,
        "load": load,
        "memory": memory,
        "detail": interfaces,
        "physical": physical,
        "brief": brief,
        "vlans": vlans,
        "arp": arp,
        "leases": leases,
        "pool_stats": pool_stats,
        "routes": routes,
        "offload": offload,
        "cpu": cpu,
        "cpuinfo": cpuinfo,
        "temperature": thermal,
    }


WAN_PORTS = tuple(name for name, _uxg, role, _idx in PORTS if role == "wan")


def on_wan(iface):
    """Whether `iface` is the WAN port, or a VLAN interface of it (eth0, eth0.100). What the router's ARP table
    holds there is the provider's equipment, not a client of the router."""
    return iface.split(".")[0] in WAN_PORTS


def _clients(reading):
    """The clients the router knows about: {mac: {ip, vlan, name, source}}.

    Two sources, merged: the DHCP leases (which say who asked for an address, and until when) and the ARP
    table (which says who is on which interface right now). A MAC in both takes the lease's address. The ARP
    entries of the WAN port are left out: the provider's gateway is not a client on the LAN.
    """
    clients = {}
    for lease in reading["leases"]:
        clients[lease["mac"]] = {"ip": lease["ip"], "vlan": None, "name": lease["name"], "source": "dhcp"}
    for iface, entries in reading["arp"].items():
        if on_wan(iface):
            continue
        vlan = reading["vlans"].get(iface)
        for entry in entries:
            mac = entry["mac"]
            found = clients.get(mac)
            if found:
                found.setdefault("vlan", vlan)
                continue
            clients[mac] = {"ip": entry["ip"], "vlan": vlan, "name": None, "source": "arp"}
    # The VLAN of a leased client comes from the network its address is in.
    for mac, client in clients.items():
        if client["vlan"] is None:
            client["vlan"] = vlan_of(client["ip"], reading)
    return clients


def _mask(prefix):
    """The four octet masks of a prefix length: /24 is [255, 255, 255, 0], /25 is [255, 255, 255, 128]."""
    bits = max(0, min(32, int(prefix)))
    out = []
    for i in range(4):
        left = bits - i * 8          # the bits of this octet that are in the network
        out.append((0xFF << (8 - left)) & 0xFF if 0 < left < 8 else (0xFF if left >= 8 else 0))
    return out


def _same_network(one, other, prefix):
    """Whether two IPv4 addresses are in the same network of that prefix length."""
    mask = _mask(prefix)
    return all((one[i] & mask[i]) == (other[i] & mask[i]) for i in range(4))


def vlan_of(address, reading):
    """The VLAN id whose network holds `address`, or None."""
    try:
        octets = [int(o) for o in address.split(".")]
    except (AttributeError, ValueError):
        return None
    if len(octets) != 4:
        return None
    for name, info in reading["detail"].items():
        vlan = reading["vlans"].get(name)
        if vlan is None:
            continue
        for cidr in info["addresses"]:
            if "/" not in cidr:
                continue
            addr, prefix = cidr.split("/")
            try:
                a = [int(o) for o in addr.split(".")]
            except ValueError:
                continue
            if len(a) != 4:
                continue
            if _same_network(octets, a, int(prefix)):
                return vlan
    return None


def networks(reading):
    """The networks the router serves: one entry per interface with an address, and one per VLAN."""
    out = []
    for name, info in sorted(reading["detail"].items()):
        addresses = [a for a in info["addresses"] if "/" in a]
        if not addresses:
            continue
        vlan = reading["vlans"].get(name)
        out.append({
            "name": name,
            "description": info["description"] or name,
            "addresses": addresses,
            "vlan": vlan,
            "up": info["state"] == "up" and info["link"],
            "mac": info["mac"],
            "counters": info["counters"],
            "speed": reading["physical"].get(name, {}).get("speed", 0),
            "full": reading["physical"].get(name, {}).get("full", True),
        })
    return out


def port_table(reading, clients):
    """The inform's port_table: one entry per physical port, in the UXG's numbering."""
    table = []
    for edgeos_name, uxg_name, role, idx in PORTS:
        info = reading["detail"].get(edgeos_name, {})
        speed = reading["physical"].get(edgeos_name, {}).get("speed", 0)
        entry = {
            "port_idx": idx,
            "name": uxg_name,
            "ifname": edgeos_name,
            "media": MEDIA_BY_SPEED.get(speed, "GE"),
            "speed": speed,
            "full_duplex": reading["physical"].get(edgeos_name, {}).get("full", True),
            "up": bool(info.get("state") == "up" and info.get("link")),
            "enable": bool(info.get("admin", True)),
            "is_uplink": role == "wan",
            "mac": info.get("mac") or "00:00:00:00:00:00",
            "rx_bytes": info.get("counters", {}).get("rx_bytes", 0),
            "tx_bytes": info.get("counters", {}).get("tx_bytes", 0),
            "rx_packets": info.get("counters", {}).get("rx_packets", 0),
            "tx_packets": info.get("counters", {}).get("tx_packets", 0),
            "rx_errors": info.get("counters", {}).get("rx_errors", 0),
            "tx_errors": info.get("counters", {}).get("tx_errors", 0),
            "rx_dropped": info.get("counters", {}).get("rx_dropped", 0),
            "tx_dropped": info.get("counters", {}).get("tx_dropped", 0),
            "rx_multicast": info.get("counters", {}).get("rx_multicast", 0),
        }
        if role == "lan":
            # A UniFi OS gateway reports its clients here: the controller reads the USG's network_table
            # host_table for the USG only, and without this shows every client as offline.
            entry["mac_table"] = [
                {"mac": mac, "ip": client["ip"], "vlan": client["vlan"] or 0, "age": 0, "uptime": 0,
                 "static": False, **({"hostname": client["name"]} if client["name"] else {})}
                for mac, client in sorted(clients.items())
            ]
        table.append(entry)
    # UniFi expects the ports in the order of their port_idx, the first one first.
    return sorted(table, key=lambda entry: entry["port_idx"])


def if_table(reading, rates=None):
    """The inform's if_table: one entry per interface, with its address and counters.

    `rates` is the throughput from edgeos_live: {interface: {"rx_bps": ..., "tx_bps": ...}}.
    An interface without a measured rate gets 0, which is what the controller reads as "no
    traffic": the rate is only known from the second reading on.
    """
    rates = rates or {}
    # The UXG's names for the physical ports. The port table already uses them; the controller reads the WAN's
    # address from the entry named by the inform's `uplink` (the UXG's eth1), so that entry has to be the
    # EdgeRouter's WAN (its eth0) and not its LAN. A VLAN interface (eth1.20) keeps the router's own name, as it
    # does in the network_table.
    uxg_name = {edgeos_name: uxg for edgeos_name, uxg, _role, _idx in PORTS}
    out = []
    for name, info in sorted(reading["detail"].items()):
        addresses = [a for a in info["addresses"] if "/" in a]
        ipv4 = [a for a in addresses if not a.startswith("fe80:") and ":" not in a]
        ipv6 = [a for a in addresses if ":" in a]
        speed = reading["physical"].get(name, {}).get("speed", 0)
        entry = {
            "name": uxg_name.get(name, name),
            "ifname": name,
            "mac": info.get("mac") or "00:00:00:00:00:00",
            "up": bool(info.get("state") == "up" and info.get("link")),
            "full_duplex": reading["physical"].get(name, {}).get("full", True),
            "speed": speed,
            "enable": bool(info.get("admin", True)),
            "num_port": 1,
            "uptime": reading.get("uptime") or 0,
        }
        if ipv4:
            entry["ip"], prefix = ipv4[0].split("/")
            entry["netmask"] = _netmask(int(prefix))
        if ipv6:
            entry["ipv6"] = [a.split("/")[0] for a in ipv6]
        c = info.get("counters", {})
        rate = rates.get(name) or {}
        entry.update({
            "rx_bytes": c.get("rx_bytes", 0), "tx_bytes": c.get("tx_bytes", 0),
            "rx_packets": c.get("rx_packets", 0), "tx_packets": c.get("tx_packets", 0),
            "rx_errors": c.get("rx_errors", 0), "tx_errors": c.get("tx_errors", 0),
            "rx_dropped": c.get("rx_dropped", 0), "tx_dropped": c.get("tx_dropped", 0),
            "rx_multicast": c.get("rx_multicast", 0),
            "rx_bps": rate.get("rx_bps", 0), "tx_bps": rate.get("tx_bps", 0),
            "drops": c.get("rx_dropped", 0) + c.get("tx_dropped", 0),
        })
        out.append(entry)
    return out


def _netmask(prefix):
    """The dotted netmask of a prefix length."""
    bits = int(prefix)
    value = ((1 << bits) - 1) << (32 - bits) if bits else 0
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def network_table(reading, clients, counts=None, rates=None):
    """The inform's network_table: one entry per network the router serves.

    `counts` is the client count of each network (edgeos_live.client_counts) and `rates` the
    throughput per interface. The lease count of a network is the one the DHCP server reports
    (`show dhcp statistics`), not the number of clients seen: the two are different things and
    the controller reads the first.
    """
    counts = counts or {}
    rates = rates or {}
    out = []
    for net in networks(reading):
        address = net["addresses"][0]
        c = net["counters"]
        rate = rates.get(net["name"]) or {}
        entry = {
            "name": net["name"],
            "address": address,
            "addresses": net["addresses"],
            "mac": net["mac"] or "00:00:00:00:00:00",
            "mtu": "1500",
            "speed": str(net["speed"]),
            "duplex": "full" if net["full"] else "half",
            "autoneg": "true",
            "l1up": "true" if net["up"] else "false",
            "up": "true" if net["up"] else "false",
            "stats": {
                "rx_bytes": str(c.get("rx_bytes", 0)), "tx_bytes": str(c.get("tx_bytes", 0)),
                "rx_packets": str(c.get("rx_packets", 0)), "tx_packets": str(c.get("tx_packets", 0)),
                "rx_errors": str(c.get("rx_errors", 0)), "tx_errors": str(c.get("tx_errors", 0)),
                "rx_dropped": str(c.get("rx_dropped", 0)), "tx_dropped": str(c.get("tx_dropped", 0)),
                "rx_multicast": str(c.get("rx_multicast", 0)), "multicast": str(c.get("rx_multicast", 0)),
                "rx_bps": rate.get("rx_bps", 0), "tx_bps": rate.get("tx_bps", 0),
            },
        }
        if net["vlan"] is not None:
            entry["vlan"] = net["vlan"]
        # The hosts of this network: the clients whose address is in it.
        hosts = [mac for mac, client in clients.items()
                 if in_network(client["ip"], net["addresses"])]
        entry["host_table"] = [
            {"mac": mac, "ip": clients[mac]["ip"], "vlan": clients[mac]["vlan"] or 0, "age": 0,
             "uptime": 0, "static": False}
            for mac in sorted(hosts)
        ]
        # The lease count: the DHCP server's own figure when it serves this network, and the
        # number of clients the router knows about otherwise.
        counted = counts.get(net["name"]) or {}
        entry["active_dhcp_lease_count"] = counted.get("dhcp_lease_count", len(hosts))
        entry["client_count"] = counted.get("clients", len(hosts))
        out.append(entry)
    return out


def in_network(address, addresses):
    """Whether `address` is in one of the CIDR networks."""
    try:
        octets = [int(o) for o in address.split(".")]
    except (AttributeError, ValueError):
        return False
    if len(octets) != 4:
        return False
    for cidr in addresses:
        if "/" not in cidr:
            continue
        addr, prefix = cidr.split("/")
        try:
            a = [int(o) for o in addr.split(".")]
        except ValueError:
            continue
        if len(a) != 4:
            continue
        if _same_network(octets, a, int(prefix)):
            return True
    return False


def inform_routes(reading):
    """The inform's routes: [{pfx, nh}] from the router's routing table."""
    out = []
    for route in reading["routes"]:
        nh = [{"intf": route["intf"], "t": "C>*" if route["kind"] == "C" else "S>*"}]
        if route["via"]:
            nh[0]["via"] = route["via"]
        if route["metric"] is not None:
            nh[0]["metric"] = f"{route['metric']}/0"
        out.append({"pfx": route["prefix"], "nh": nh})
    return out


def active_leases(reading):
    """The inform's ipv4_active_leases: [{mac, ip, hostname, leaseExpiry}]."""
    out = []
    for lease in reading["leases"]:
        entry = {"mac": lease["mac"], "ip": lease["ip"]}
        if lease["expiry"] is not None:
            entry["leaseExpiry"] = lease["expiry"]
        if lease["name"]:
            entry["hostname"] = lease["name"]
        out.append(entry)
    return out


def gateway_payload(reading, state, ip, inform_url, hostname="edge-router", rates=None):
    """The whole inform payload of a UniFi gateway (UXG), as the controller expects it.

    The fields and their names come from the prior art (amd989/unifi-gateway, NOTICE) and from
    docs/edgeos.md; the values come from the router's own readings.

    `rates` is the throughput from edgeos_live (the change of the counters between two readings).
    """
    import edgeos_live as live
    clients = _clients(reading)
    counts = live.client_counts(reading)
    rates = rates or {}
    version = reading["version"]
    memory = reading.get("memory") or {}
    up = reading.get("uptime") or 0
    total = memory.get("total") or 0
    used = memory.get("used") or 0
    lan = reading["detail"].get("eth1", {})
    lan_addresses = [a for a in lan.get("addresses", []) if "/" in a and ":" not in a]
    lan_ip, lan_prefix = (lan_addresses[0].split("/") if lan_addresses else ("0.0.0.0", "24"))
    wan = reading["detail"].get("eth0", {})
    wan_state = live.wan_state(reading)
    offload = reading.get("offload") or {}

    payload = {
        # identity
        "mac": lan.get("mac") or "00:00:00:00:00:00",
        "serial": version.get("serial") or (lan.get("mac") or "").replace(":", ""),
        "model": MODEL,
        "model_display": MODEL_DISPLAY,
        "version": version.get("version", FIRMWARE),
        "hostname": hostname,
        "ip": lan_ip,
        "netmask": _netmask(int(lan_prefix)),
        "inform_url": inform_url,
        # the inform's own state
        "default": not state.get("adopted", False),
        "state": 2 if state.get("adopted") else 1,
        "discovery_response": False,
        "time": int(state.get("now") or 0),
        "uptime": up,
        # the gateway's own tables
        "port_table": port_table(reading, clients),
        "if_table": if_table(reading, rates),
        "network_table": network_table(reading, clients, counts, rates),
        "routes": inform_routes(reading),
        "ipv4_active_leases": active_leases(reading),
        # The live figures the first reading did not carry. They are the router's own
        # numbers, and the controller has no other source for them.
        "wan_state": wan_state,
        "client_counts": counts,
        "dhcp_leases": live.lease_table(reading),
        "routing_table": live.routing_table(reading),
        "system-stats": {
            # EdgeOS has no command that gives a CPU percentage: the value is left at 0 rather than invented.
            "cpu": "0.0",
            "mem": f"{100 * used / total:.1f}" if total else "0.0",
            "uptime": str(up),
        },
        "sys_stats": {
            "loadavg_1": reading["load"][0] if reading.get("load") else 0,
            "loadavg_5": reading["load"][1] if len(reading.get("load") or []) > 1 else 0,
            "loadavg_15": reading["load"][2] if len(reading.get("load") or []) > 2 else 0,
            "mem_total": total,
            "mem_used": used,
            "mem_free": memory.get("free", 0),
        },
        # WAN health. The EdgeRouter has no latency command in the captures, so the figures are 0: the
        # controller then shows the WAN without a latency, which is honest.
        "uptime_stats": {
            "WAN": {
                "uptime": up if wan_state.get("up") else 0,
                "availability": 0,
                "latency_average": 0,
                "time_period": 300,
                "monitors": [],
                "alerting_monitors": [],
            }
        },
        # What this gateway cannot do, said plainly. `has_dpi` is not hardcoded: it is what `show ubnt offload`
        # says about the Traffic Analysis module on this router, so the claim cannot drift from the device.
        "has_dpi": offload.get("dpi") == "enabled",
        "has_fan": False,
        # The temperature sensor, or its absence, is read from the device too: this router has no
        # thermal zone, so the capture answers with the shell's error and the claim is False.
        "has_temperature": reading.get("temperature") is not None,
        "has_eth1": True,
        "isolated": False,
        "locating": False,
        "uplink": "eth1",       # the UXG's WAN port
        "config_network_wan": {"type": "dhcp"},
        "speedtest-status": {
            "latency": 0, "rundate": 0, "runtime": 0,
            "status_download": 0, "status_ping": 0, "status_summary": 0, "status_upload": 0,
            "xput_download": 0, "xput_upload": 0,
        },
        # The udapi features the gateway claims. Without them the controller sends no udapi config sections
        # at all (the prior art says so); the write path decides what may be claimed.
        "udapi_version": {"versionDetail": dict(UDAPI_VERSION_DETAIL)},
        "fw_caps": 3,
        "required_version": "4.0.0",
    }
    return payload


# --- the backend -------------------------------------------------------------------------------------------

class EdgeOSBackend(Backend):
    """The EdgeRouter, presented to the controller as a UniFi gateway.

    The backend reads by default and writes only when the operator turned the write path on: the apply
    flag (`EDGEOS_APPLY`) and at least one feature flag have to be on. With the flags off, `apply()`
    translates the controller's config and reports what it would do, and nothing is sent.

    The write itself is the atomic commit-confirm of agent/edgeos_apply.py: the router undoes the
    change by itself unless the agent can verify the router afterwards (a new management session, a
    ping of the WAN gateway and a DNS lookup) and confirms it.
    """

    label, docs = "edgeos", "docs/edgeos.md"
    # The agent's own device login (devauth.py), which every backend runs: `device-ssh` is that, not the switch's
    # own console. No switch feature is claimed: this backend changes nothing the controller's switch
    # features would act on, so the controller is offered nothing it could not act on.
    features = frozenset({"device-ssh"})
    _failing_since = 0       # when the reads began to fail; 0 while they work
    _warned = False          # whether the log has said that the agent stopped informing
    # The router keeps the configuration: the push is a commit-confirm transaction, so a config that was
    # applied and confirmed is still on the router after the agent restarts. The agent therefore does not
    # re-apply the saved config at every start (dragoman.py): that would write to the router again for
    # nothing, and the drift check would call every hand-made change a drift.
    keeps_config = True

    def __init__(self, state_dir, mac=None):
        self.host = os.environ["EDGEOS_HOST"]
        self.port = int(os.environ.get("EDGEOS_PORT", "22"))
        self.user = os.environ["EDGEOS_USER"]
        self.key = os.environ["EDGEOS_KEY"]
        self.hostname = os.environ.get("EDGEOS_HOSTNAME", "edge-router")
        # The pushes whose change the router reverted: the digest of the commands, kept in the state directory. The
        # same commands are not sent again (a failed check would reboot the router again, every retry).
        self._state_files(state_dir)
        self.pins = pin.Pins(state_dir, repin=os.environ.get("EDGEOS_REPIN", "0") == "1",
                             repin_var="EDGEOS_REPIN")
        self._reading = None
        self._error = None
        self._last = 0.0
        # The throughput: the counters of the last reading, and the rates worked out from them.
        self._rates = live.Rates()
        # The seed: the router's own configuration, imported into the controller's view. It is
        # kept so the next reading can be compared with it (the drift check).
        self._seed = None
        self._seed_error = None
        # The write path's flags: every feature is off by default, and so is the push itself.
        self.flags = flags_.state(os.environ)
        self.override = flags_.override_enabled(os.environ)
        # The last push's report, so the agent's log says what happened.
        self.last_push = None
        log.info("edgeos backend: %s, %s; the only commands it may send are on its allow-list",
                 self.host, "read-only" if self.read_only else
                 f"the write path is armed for {', '.join(self.flags['enabled']) or 'nothing'}")

    def _state_files(self, state_dir):
        """The files the write path keeps in the state directory (agent/edgeos_record.py): the pushes the router
        reverted, what the agent last wrote, the push that was sent and not heard from, and the config that was given
        while the write path was off."""
        self._reverted_path = os.path.join(state_dir, "edgeos-reverted.json")
        self._reverted = self._load_reverted()
        self._record = record_.Record(state_dir)
        self._pending = record_.Pending(state_dir)
        self._unapplied = record_.Unapplied(state_dir)

    # A backend built without its constructor (the tests') has no state directory: its files are kept in memory.
    @property
    def record(self):
        if getattr(self, "_record", None) is None:
            self._record = record_.Record()
        return self._record

    @property
    def pending(self):
        if getattr(self, "_pending", None) is None:
            self._pending = record_.Pending()
        return self._pending

    @property
    def unapplied(self):
        if getattr(self, "_unapplied", None) is None:
            self._unapplied = record_.Unapplied()
        return self._unapplied

    @property
    def guard(self):
        """The guard for this router.

        It is this router's own guard and not the process's: the facts it holds (which network is the
        management network, and what the management address is) belong to one router, so two routers in
        one agent cannot overwrite each other's facts.
        """
        if getattr(self, "_guard", None) is None:
            self._guard = guard.Guard()
        return self._guard

    @property
    def read_only(self):
        """Whether the backend may not change the router.

        It may not, unless the operator turned the write path on: the apply flag and at least one
        feature flag. With the flags off the backend reads, and `apply()` reports what it would do
        without sending anything.
        """
        return not flags_.apply_enabled(os.environ)

    # --- the read side -----------------------------------------------------------------------------------------

    async def _ask(self):
        """One SSH session, and one reading."""
        async with self.pins.ssh(self.host, self.port, username=self.user,
                                  client_keys=[self.key], agent_path=None,
                                  connect_timeout=SSH_TIMEOUT, login_timeout=SSH_TIMEOUT) as conn:
            async with Cli(conn) as cli:
                return await EdgeOS(cli).read()

    def read(self):
        """The reading, taken now. Raises OSError or EdgeError when the router does not answer."""
        try:
            answers, files = asyncio.run(asyncio.wait_for(self._ask(), READ_TIMEOUT))
        except asyncssh.Error as exc:
            raise ConnectionError(str(exc) or type(exc).__name__) from None
        except (OSError, TimeoutError) as exc:
            raise ConnectionError(str(exc) or type(exc).__name__) from None
        return build(answers, files)

    def tick(self):
        """Refresh the reading, at most every READ_EVERY seconds. Must not raise."""
        now = time.time()
        try:
            self._retry_unapplied(now)
        except Exception as exc:                      # noqa: BLE001 - tick() must not raise
            log.info("edgeos: applying the kept config failed (%s)", exc)
        if now - self._last < READ_EVERY:
            return
        self._last = now
        try:
            self._reading = self.read()
            self._error = None
            if self._failing_since:
                log.info("edgeos: reads of %s work again after %d s", self.host, int(now - self._failing_since))
            self._failing_since, self._warned = 0, False
            # The throughput, from this reading and the one before it.
            self._rates.apply(self._reading, now)
        except Exception as exc:
            self._error = str(exc) or type(exc).__name__
            self._failing_since = self._failing_since or now
            if now - self._failing_since < STALE_MAX:
                log.info("edgeos: reading of %s failed (%s); the last one is kept", self.host, self._error)
            elif not self._warned:
                self._warned = True
                log.info("WARNING: reads of %s have failed for %d s (%s): not informing until one works, so the "
                         "controller shows the router disconnected", self.host, int(now - self._failing_since),
                         self._error)

    def seed(self):
        """The router's own configuration, imported into the controller's view.

        Nothing is pushed: the seed is plain data, and every object in it says the router owns it.

        The seed is what the controller's view is built from, so it is read once and kept. The
        drift check reads the configuration again (read_config()) and compares it with this.
        """
        if self._seed is not None:
            return self._seed
        current = self.read_config()
        if current is None:
            return None
        self._seed = current
        self._seed_error = None
        return self._seed

    def read_config(self):
        """The router's running configuration, imported into the controller's view. Read now."""
        try:
            answers, _files = asyncio.run(self._ask())
        except Exception as exc:
            self._seed_error = str(exc)
            log.info("edgeos: the configuration of %s could not be read (%s)", self.host, exc)
            return None
        try:
            current = seed.seed(answers["show configuration"])
        except Exception as exc:
            self._seed_error = str(exc)
            log.info("edgeos: the configuration of %s could not be parsed (%s)", self.host, exc)
            return None
        self._hold_management(current)
        return current

    def _hold_management(self, current):
        """Tell this router's guard which network is the management network.

        The management VLAN is the untagged one on the management interface: the agent's SSH session
        runs over it, and the DHCP scope that serves it is what the guard holds. The subnet comes
        from the router's own configuration, so the guard follows the device and not a constant.

        Nothing is held when the configuration says nothing about it: the guard's other three
        refusals still stand, and the management scope is then not identifiable.
        """
        for network in (current or {}).get("networks") or []:
            if network.get("name") != guard.MGMT_INTERFACE or network.get("vlan") is not None:
                continue
            for address in network.get("addresses") or []:
                if "/" in str(address):
                    self.guard.learn(address=str(address), subnet=str(address))
                    return self.guard.mgmt_subnet
        return None

    def drift(self):
        """The differences between the router's configuration now and the seed.

        Read-only: the report names the differences and repairs nothing. This backend never
        writes to the router.

        The seed is the configuration the controller's view was built from; the running
        configuration is read again for this check. A router that was changed by hand shows up
        here, and nothing is done about it.
        """
        kept = self._seed
        if kept is None:
            kept = self.seed()
        current = self.read_config()
        if current is None or kept is None:
            return {"read_only": True, "repaired": False, "differences": [], "count": 0,
                    "summary": "no drift report: the configuration could not be read",
                    "in_sync": False, "available": False}
        report = drift_.report(current, kept)
        report["available"] = True
        return report

    def table(self):
        """The port table, in the shape the agent expects of a switch: one dict per UniFi port.

        The gateway's own port_table is in gateway_payload(); this is the same ports as the agent's rate
        bookkeeping and drift checks expect.
        """
        reading = self._reading or {}
        clients = _clients(reading)
        rows = []
        for entry in port_table(reading, clients):
            rows.append({
                "port_idx": entry["port_idx"],
                "name": entry["name"],
                "up": entry["up"],
                "enable": entry["enable"],
                "speed": entry["speed"],
                "media": entry["media"],
                "full_duplex": entry["full_duplex"],
                "is_uplink": entry["is_uplink"],
                "mac": entry["mac"],
                "rx_bytes": entry["rx_bytes"],
                "tx_bytes": entry["tx_bytes"],
                "rx_packets": entry["rx_packets"],
                "tx_packets": entry["tx_packets"],
                "rx_errors": entry["rx_errors"],
                "tx_errors": entry["tx_errors"],
                "rx_dropped": entry["rx_dropped"],
                "tx_dropped": entry["tx_dropped"],
                "rx_multicast": entry["rx_multicast"],
                "mac_table": entry.get("mac_table", []),
                "mac_table_count": len(entry.get("mac_table", [])),
            })
        return rows

    def system(self):
        """{uptime, cpu, mem_total, mem_used}: what the router reports."""
        reading = self._reading or {}
        memory = reading.get("memory") or {}
        out = {}
        if reading.get("uptime"):
            out["uptime"] = reading["uptime"]
        if memory.get("total"):
            out["mem_total"] = memory["total"]
            out["mem_used"] = memory["used"]
        # No CPU percentage: EdgeOS has no command that gives one, and the agent must not invent one.
        return out

    def lldp(self):
        """No LLDP neighbours: the EdgeRouter does not run LLDP, and nothing in the captures offers any."""
        return []

    def environment(self):
        """The temperature, if this device has a sensor, and the fan.

        The EdgeRouter Lite has no thermal zone: the capture of the read is the shell's error, so
        there is no temperature to report. The claim comes from the reading, not from a constant.
        """
        reading = self._reading or {}
        temperature = reading.get("temperature")
        return {"general_temperature": temperature, "has_fan": False,
                "has_temperature": temperature is not None,
                "overheating": False}

    def offline(self):
        """True while the router has been unreachable for so long that its last reading would be a lie: the agent
        then stops informing, and the controller shows the gateway disconnected, as it would a real one. The same
        rule as polled.PolledBackend.offline(): the last reading is reported for STALE_MAX seconds, and never when
        there was no good one."""
        return bool(self._failing_since) and (not self._reading or time.time() - self._failing_since >= STALE_MAX)

    def problem(self):
        """Why the agent cannot do its job right now, or None."""
        if self.offline():
            return f"{self.host} unreachable for {int(time.time() - self._failing_since)} s: not informing"
        return self._error

    # --- the adoption flow ---------------------------------------------------------------------------------------

    def adopted(self):
        """A new adoption: the seed is dropped.

        The seed is the router's configuration imported into the **previous** controller's view of
        the device. A new controller has a view of its own, and the objects in the old seed say
        "owned by the router" in the old controller's language, so they must not be carried into
        the new one: the seed is read again from the router, and the new controller's own config
        arrives on top of it.

        The router itself is not touched: this is a read, and the router keeps running what it runs. A config that was
        kept from a dry run is the old controller's too: it is dropped, so its routes are not sent after the new adoption.
        """
        self._seed = None
        self._seed_error = None
        self._drop_unapplied()

    def forgotten(self):
        """The controller forgot the device: the seed is dropped too.

        The router keeps its own configuration; the agent simply stops holding the old controller's
        view of it. Nothing is written to the router, and nothing is repaired. The config kept from a dry run is the old
        controller's, and goes too.
        """
        self._seed = None
        self._seed_error = None
        self._drop_unapplied()

    def _drop_unapplied(self):
        """Forget the config that was kept to be applied later, and the pause before its next try."""
        self.unapplied.clear()
        self._unapplied_wait = 0
        self._unapplied_next = 0.0

    def adopt_guard(self, login, url=None):
        """Why an adoption must be refused, or None to allow it.

        An adoption over inform is refused while the write path is armed, exactly as every other
        backend refuses it while it applies (docs/protocol.md, "Adoption"): a controller that takes
        the device over a key that is public would push a config to a router that the agent may be
        about to change. With the write path off (the default) an adoption is allowed, and the
        first thing the agent does with the new controller's config is a dry run.

        The `login` is "factory" (the controller's SSH set-adopt), "site" (a site login) or
        "inform" (a key in mgmt_cfg); only an adoption over inform is refused.
        """
        if login == "inform" and not self.read_only:
            return ("the write path is armed (EDGEOS_APPLY=1): an adoption over inform is refused, because the "
                    "controller could push a config to the router over a public key")
        return None

    def gateway_payload(self, state, ip, inform_url):
        """The whole inform payload of a UniFi gateway. The agent uses it in place of its own.

        The agent lays its own fields over this one (the MAC it is known by, the inform URL, the
        cfgversion), so what is built here is the device's half: the network table, the routes, the
        leases, the udapi version the controller reads to decide what to send.

        None when the router has not been read yet: the agent then sends the identity fields only,
        and the controller shows the device as pending.
        """
        reading = self._reading or {}
        if not reading:
            return None
        state = dict(state)
        # The inform's own clock. The agent's state does not carry one, so it is taken here.
        state["now"] = int(time.time())
        return gateway_payload(reading, state, ip, inform_url, self.hostname, self._rates.rates)

    # --- the write side -----------------------------------------------------------------------------------------

    # How long to wait before the config that was given while the write path was off is applied again after a push
    # that did not go through, doubling up to the longest wait; in seconds.
    UNAPPLIED_FIRST = 300
    UNAPPLIED_MAX = 3600
    _unapplied_wait = 0
    _unapplied_next = 0.0

    def _retry_unapplied(self, now):
        """Apply the config that was given while the write path was off, once the write path is on.

        The controller is told a config is applied when `apply()` returns True, and does not send it again until it
        changes; with the write path off nothing was written, so `apply()` kept the config (agent/edgeos_record.py) and
        the agent does not re-apply a saved config at every start (`keeps_config`). Without this, turning the write path
        on would do nothing until somebody changed the config in the controller. A push that does not go through is
        tried again after a pause that doubles; a config the controller sends in the meantime replaces this one.
        """
        if self.read_only or now < self._unapplied_next:
            return
        text = self.unapplied.take()
        if not text:
            return
        log.info("edgeos: the write path is on and the config given while it was off was not applied: applying it")
        try:
            done = self._apply(text)
        except Exception as exc:                      # noqa: BLE001 - tick() must not raise
            log.info("edgeos: the config given while the write path was off could not be applied (%s)", exc)
            done = False
        if done is True:
            self.unapplied.clear()
            self._unapplied_wait = 0
        else:
            self._unapplied_wait = min(max(self._unapplied_wait * 2, self.UNAPPLIED_FIRST), self.UNAPPLIED_MAX)
            self._unapplied_next = now + self._unapplied_wait
            log.info("edgeos: it was not applied (%s); another try in %d s",
                     (self.last_push or {}).get("reason") or "see above", self._unapplied_wait)

    def apply(self, system_cfg):
        """Make the router run the controller's config. See `_apply`.

        A config the controller sends while the write path is on replaces the one that was kept from when it was off.
        """
        if not self.read_only:
            self.unapplied.clear()
        return self._apply(system_cfg)

    def _apply(self, system_cfg):
        """Make the router run the controller's config.

        The shape of it:

          1. The controller's `system_cfg` is read (the udapi document a UXG is provisioned with).
          2. It is translated into the EdgeOS command sets, and every change is checked against the
             lock-out guard and the ownership rule before it becomes a command.
          3. **Nothing is sent** unless the apply flag and at least one feature flag are on. With
             the flags off the translation is reported and the router is left alone: the dry run.
          4. With the flags on, the change is made in one commit-confirm transaction, verified, and
             confirmed. The save is left to the operator.

        The return value is what the agent expects of `apply()`: True when the router runs the
        config, False when it refused part of it, and None when the push broke off. A push that was
        held (a drift, a refusal by the guard) is False, and the reason is in `last_push`.
        """
        try:
            config = cfg_.parse(system_cfg)
        except cfg_.NotAConfig as exc:
            log.info("edgeos: the controller's config was not read (%s); nothing was sent to %s", exc, self.host)
            self.last_push = {"sent": False, "reason": str(exc)}
            return False
        env = os.environ
        # The guard must know this router's management address before it judges the config: the
        # address is read off the router's own configuration, and without it the guard cannot tell a
        # config that moves the management network from one that keeps it.
        current = self.read_config()
        self._hold_management(current)
        # A push that was sent and whose end the agent has not heard (a lost connection, a restart) comes first: the
        # router may have committed it and be waiting for its confirm or its revert. It is settled before the config is
        # planned, because what it wrote is the agent's and the plan must know.
        if current is not None and flags_.apply_enabled(env):
            held = self._settle_pending(current)
            if held:
                log.info("edgeos: the push was held (%s); nothing was sent to %s", held, self.host)
                self.last_push = {"sent": False, "held": True, "pending": True, "reason": held}
                return False
        try:
            result = translate_.translate(config, env, self.guard, running=current, record=self.record)
        except Exception as exc:                      # noqa: BLE001 - the push must not break the agent
            log.info("edgeos: the controller's config could not be translated (%s); nothing was sent to %s",
                     exc, self.host)
            self.last_push = {"sent": False, "reason": f"the config could not be translated: {exc}"}
            return False
        changes = result["changes"]
        deletes = result.get("deletes") or []
        refused = result["refused"]
        # A push is made only against a router whose configuration was read: what is on it is what the ownership
        # check, the drift check and the management guard compare the push with. Without it none of them can say
        # no, and "nothing found" would read as "nothing in the way".
        if result["features"]["apply"]:
            unreadable = self._unchecked(current)
            if unreadable:
                log.info("edgeos: the push was held (%s); nothing was sent to %s", unreadable, self.host)
                self.last_push = {"sent": False, "held": True, "unreadable": True, "reason": unreadable,
                                  "refused": refused}
                return False
        for item in refused:
            log.info("edgeos: %s was not pushed: %s", item["feature"], item["reason"])
        for item in result.get("skipped") or []:
            log.info("edgeos: %s: %r is not written: %s", item["feature"], item["name"], item["reason"])
        report = {"changes": [c.as_dict() for c in changes], "deletes": [self._delete_dict(d) for d in deletes],
                  "unchanged": result.get("unchanged") or [], "drift": result.get("drift") or [],
                  "refused": refused, "skipped": result.get("skipped") or [], "features": result["features"],
                  "unsupported": result["unsupported"]}
        if not result["features"]["apply"]:
            log.info("edgeos: the write path is off (EDGEOS_APPLY=%s, features on: %s); %d change(s) and %d "
                     "deletion(s) were rendered and none was sent to %s",
                     env.get("EDGEOS_APPLY", "0"), ", ".join(result["features"]["enabled"]) or "none",
                     len(changes), len(deletes), self.host)
            # Nothing was written, so this config is not applied: it is kept, and the backend applies it by itself
            # when the write path is turned on (tick), because the controller is told it is applied and does not
            # send it again.
            self.unapplied.keep(system_cfg)
            self.last_push = {**report, "sent": False, "dry_run": True, "unchecked": self._unchecked(current),
                              "reason": "the write path is off: nothing was sent"}
            return True
        override = flags_.override_enabled(env)
        # A hand-made change to a route the controller has dropped is drift; with the override on there is still nothing
        # to write for it (the route stays as it is), so that is a push of nothing, not a commit of nothing.
        if not changes and not deletes and not ((result.get("drift") or []) and not override):
            log.info("edgeos: the router already runs what the controller asks for, or the agent writes nothing of "
                     "it; %s was not changed", self.host)
            self.last_push = {**report, "sent": False, "reason": "there was nothing to change"}
            self._refresh_record(result, current, current)
            return not self._refusals(result)
        # The drift check: an object the agent wrote that is not as the agent wrote it (changed by hand), or that the
        # agent cannot show it wrote (no record), holds the push, unless the operator overrode it.
        drift = result.get("drift") or []
        if drift and not override:
            first = drift[0]
            reason = (f"{len(drift)} object(s) the agent owns were changed by hand and the push is held: "
                      f"{first['kind']} {first['number']}"
                      + (f" in {first['scope']}" if first.get("scope") else "") + f" ({first['why']}). "
                      f"Set EDGEOS_OVERRIDE=1 to write the controller's value over it, or make the change in the "
                      f"controller.")
            log.info("edgeos: the push was held (%s); nothing was sent to %s", reason, self.host)
            self.last_push = {**report, "sent": False, "held": True, "drift": drift, "reason": reason}
            return False
        if drift:
            log.info("edgeos: EDGEOS_OVERRIDE=1: %d hand-made change(s) are written over", len(drift))
        # The push itself: one commit-confirm, verified, then confirmed.
        # The router's own next hop: the WAN check of the verification pings it. Without it the check is not run,
        # and a push is confirmed on two checks, not three: the report says so.
        gateway = self._wan_gateway()
        if not gateway:
            log.info("edgeos: no default route's next hop was found on %s; the WAN ping is not part of the "
                     "verification", self.host)
        commands = translate_.commands_of(changes)
        for d in deletes:                              # as the applier sends them: each delete once
            if apply_.delete_command(d["path"]) not in commands:
                commands.append(apply_.delete_command(d["path"]))
        digest = record_.digest(commands)
        if digest in self._reverted:
            reason = ("these commands were sent before and the router went back to the configuration it had, "
                      "because the change was not confirmed: they are not sent again until the controller's config "
                      f"changes (or {self._reverted_path} is deleted, after the cause has been found)")
            log.info("edgeos: the push was held (%s); nothing was sent to %s", reason, self.host)
            self.last_push = {**report, "sent": False, "held": True, "reverted": True, "reason": reason}
            return False
        try:
            applier = apply_.Applier(self._write_session, override=override, gateway=gateway,
                                     dns_name=env.get("EDGEOS_VERIFY_DNS_NAME") or apply_.DNS_PROBE)
        except ValueError as exc:
            log.info("edgeos: %s; nothing was sent to %s", exc, self.host)
            self.last_push = {**report, "sent": False, "reason": str(exc)}
            return False
        self.pending.expect = {
            "present": [{"kind": plan_.kind_of(c), "scope": plan_.scope_of(c), "number": plan_.number_of(c),
                         "fields": c.fields} for c in changes if plan_.kind_of(c)],
            "absent": [record_.key(d["kind"], d["scope"], d["number"]) for d in deletes]}
        try:
            outcome = asyncio.run(applier.apply(changes, deletes=[d["path"] for d in deletes], journal=self.pending))
        except apply_.NotConfirmed as exc:
            log.info("edgeos: the change was committed but not confirmed (%s); the router goes back to the "
                     "configuration it had", exc)
            # The push stays written down (`self.pending`): the router may still be waiting to revert it, and until its
            # window has passed the agent cannot tell which configuration it has. `_settle_pending` says so on the next
            # try, and only then forgets the push (and records what the router really has).
            self._remember_reverted(digest)
            self.last_push = {**report, "sent": True, "confirmed": False, "checks": exc.checks, "reason": str(exc)}
            return False
        except apply_.OutcomeUnknown as exc:
            # The push stays written down (agent/edgeos_record.py): the same commands are not sent again, and
            # nothing is, until the router has settled.
            log.info("edgeos: the push to %s broke off and its outcome is not known (%s)", self.host, exc)
            self.last_push = {**report, "sent": True, "confirmed": None, "unknown": True, "reason": str(exc)}
            return None
        except apply_.ApplyRefused as exc:
            log.info("edgeos: the router refused the change (%s); nothing was committed", exc)
            self.last_push = {**report, "sent": False, "reason": str(exc)}
            return False
        log.info("edgeos: %d change(s) and %d deletion(s) committed and confirmed on %s; %s", len(changes),
                 len(deletes), self.host, outcome.get("reason"))
        self._refresh_record(result, current, self.read_config())
        self.pending.settle()
        self.last_push = {**apply_.report(outcome), "deletes": report["deletes"], "unchanged": report["unchanged"],
                          "refused": refused, "skipped": report["skipped"]}
        # A push with a part that was refused is not "applied": the controller keeps the config owed, with the reason.
        return not self._refusals(result)

    @staticmethod
    def _refusals(result):
        """The refusals that make a push incomplete: those of the features that are on.

        The lock-out check also runs for a feature that is off (its refusal is reported, so the operator hears about a
        config that moves the management network), but a feature that is off is not owed, and a config the agent does
        not write is not one it failed to apply."""
        enabled = set(result["features"]["enabled"])
        return [item for item in result["refused"] if item["feature"] in enabled]

    @staticmethod
    def _delete_dict(item):
        """A planned deletion as plain data, for the report."""
        return {"kind": item["kind"], "scope": item["scope"], "number": item["number"], "feature": item["feature"],
                "path": [list(step) if isinstance(step, tuple) else step for step in item["path"]]}

    def _settle_pending(self, current):
        """Deal with a push that was sent and whose end was not heard: the reason to hold, or None when it is settled.

        Until the router's own revert window has passed (and a margin) the router may be committing, waiting for a
        confirm, or rebooting: nothing is sent. After it the router shows which: if it has what the push was to leave,
        the push was applied and what it wrote is recorded as the agent's; if not it went back to its saved
        configuration, and the same commands are held (they would do it again). The push is then forgotten either way.
        """
        item = self.pending.item
        if not item:
            return None
        wait = self.pending.waiting()
        if wait:
            when = time.strftime("%H:%M:%S", time.gmtime(item["sent"]))
            return (f"a push of {item['commands']} command(s) was sent at {when} UTC and the agent did not hear how "
                    f"it ended: the router may have committed it and be waiting for its confirm or its revert. "
                    f"Nothing is sent for another {int(wait)} s, when that is settled (or delete "
                    f"{self.pending.path} after looking at the router)")
        objects = plan_.router_objects(current)
        if self.pending.took(objects, plan_.same):
            log.info("edgeos: the push that was not heard from was applied: the router has what it was to leave")
            wrote = [o for o in objects if record_.key(o["kind"], o["scope"], o["number"]) in
                     {record_.key(w["kind"], w.get("scope"), w["number"])
                      for w in (item.get("expect") or {}).get("present") or []}]
            self.record.adopt(wrote)
        else:
            log.info("edgeos: the push that was not heard from is not on the router: it was reverted or never "
                     "committed, and the same commands are held")
            self._remember_reverted(item["digest"])
        self.pending.settle()
        return None

    def _refresh_record(self, result, before, after):
        """Record what the agent now has on the router: the objects it owns, as the router has them.

        `after` is the router's configuration read back after a confirmed push; when it could not be read, the objects
        are taken from what was sent and what was already right. Only the kinds of the features whose translation was
        not refused are touched, so a feature that is off keeps what it had.
        """
        kinds = [kind for kind, feature in plan_.FEATURE.items() if feature in (result.get("ok_features") or [])]
        if not kinds:
            return
        sent = {(plan_.kind_of(c), plan_.scope_of(c), plan_.number_of(c)): c for c in result["changes"]
                if plan_.kind_of(c)}
        wanted_routes = {(item["scope"], item["number"]) for item in result.get("unchanged") or []
                         if item["kind"] == "static_route"}
        wanted_routes |= {(scope, number) for (kind, scope, number) in sent if kind == "static_route"}
        entries = []
        source = after if after is not None else before
        for obj in plan_.router_objects(source):
            kind = obj["kind"]
            if kind not in kinds:
                continue
            if (obj["scope"], obj["number"]) not in wanted_routes:
                continue                     # a route is the agent's only when it wrote or asked for it
            entries.append(obj)
        if after is None:
            # Read back failed: what was sent is what the router has now (the router's own objects it already had are
            # in `before`).
            deleted = {(d["kind"], d["scope"], d["number"]) for d in result.get("deletes") or []}
            entries = [e for e in entries if (e["kind"], e["scope"], e["number"]) not in deleted
                       and (e["kind"], e["scope"], e["number"]) not in sent]
            for (kind, scope, number), change in sent.items():
                if kind in kinds:
                    entries.append({"kind": kind, "scope": scope, "number": number,
                                    "description": change.description, "fields": change.fields})
        # A route the agent wrote, that was changed by hand, and that the controller has dropped is not deleted (with the
        # override on too): it stays on the router, so it stays in the record, as the agent wrote it. What the router has
        # now is the hand-made change, and recording that would make it the agent's.
        have = {(e["kind"], e["scope"], e["number"]) for e in entries}
        for item in result.get("drift") or []:
            wrote = item.get("wrote")
            if item["kind"] == "static_route" and item.get("want") is None and wrote is not None \
                    and (item["kind"], item["scope"], item["number"]) not in have:
                entries.append({"kind": item["kind"], "scope": item["scope"], "number": item["number"],
                                "description": None, "fields": wrote})
        self.record.replace(kinds, entries)

    # The pushes the router reverted (see __init__); a backend built without __init__ has none.
    _reverted = ()
    _reverted_path = None

    def _load_reverted(self):
        """The digests of the pushes the router reverted, from the state directory (none when there is no file)."""
        try:
            with open(self._reverted_path) as fh:
                return [str(d) for d in json.load(fh)][-20:]
        except (OSError, ValueError, TypeError):
            return []

    def _remember_reverted(self, digest):
        """Keep the digest of a push whose change the router reverts, so the same commands are not sent again."""
        self._reverted = [*self._reverted, digest][-20:]
        if not self._reverted_path:
            return
        try:
            fd = os.open(self._reverted_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(self._reverted, fh)
        except OSError as exc:
            log.info("edgeos: the reverted push could not be remembered (%s)", exc)

    def _wan_gateway(self):
        """The next hop of the router's default route, read from `show ip route`; None when it is not known."""
        try:
            answers, _files = asyncio.run(self._ask())
            routes = parse.routes(answers["show ip route"])
        except Exception as exc:                       # noqa: BLE001 - the push must not break
            log.info("edgeos: the routes of %s could not be read (%s)", self.host, exc)
            return None
        for route in routes:
            if route.get("prefix") == "0.0.0.0/0" and route.get("via") and live._is_address(route["via"]):
                return route["via"]
        return None

    def _unchecked(self, current):
        """Why a push cannot be checked against the router, or None when it can.

        Two things must be known: the router's configuration (it was read and parsed), and its management network
        (the guard cannot hold the management DHCP scope, or the address the agent's session runs over, without it).
        """
        if current is None:
            return (f"the configuration of {self.host} could not be read or parsed, so the push cannot be checked "
                    f"against what is on the router: the objects that are not the agent's, the drift of the "
                    f"agent's own, and the management network the guard protects")
        if not self.guard.mgmt_subnet:
            return (f"the management network of {self.host} ({guard.MGMT_INTERFACE}) was not found in its "
                    f"configuration, so the guard cannot hold its DHCP scope or its address: nothing is sent")
        return None

    def _write_session(self):
        """A session for the write path: the same login as the read path, on the same key.

        The session's group is the one the transaction needs: `vyattacfg`, or the files the
        transaction writes belong to the wrong group and no other administrator can change them.
        """
        return _WriteSession(self)

    def write_plan(self):
        """The login the write path uses, as plain data: the role, the method and the group.

        This is what the agent's log says at start, and what the tests check. The role is `admin`
        because EdgeOS has no role that can read the configuration and change it; the trade-off is
        written down in agent/edgeos_access.py.
        """
        return access_.login_plan(os.environ)


class _WriteSession:
    """The write path's SSH session.

    It is separate from the read session of agent/edgeos.py: the read session's command allow-list
    has no write command on it at all, and a write must never be sent through it.
    """

    def __init__(self, backend):
        self.backend = backend

    async def __aenter__(self):
        self._conn = await self.backend.pins.ssh(
            self.backend.host, self.backend.port, username=self.backend.user,
            client_keys=[self.backend.key], agent_path=None,
            connect_timeout=SSH_TIMEOUT, login_timeout=SSH_TIMEOUT)
        return apply_.Session(self._conn, group=access_.CONFIG_GROUP)

    async def __aexit__(self, *exc):
        self._conn.close()
        return False
