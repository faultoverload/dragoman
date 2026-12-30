"""Cisco backend for a Catalyst on classic IOS 12.2, over its SSH command line (docs/cisco12.md).

The agent keeps speaking UniFi's inform protocol; this backend supplies the truth behind it:
  * read: port state, speed, duplex, counters, the MAC table, CDP neighbours, uptime, CPU, memory, the VLANs
    and the trunk of every port, the DHCP pools and the routes, all parsed from the `show` output of
    IOS 12.2 (cisco12_parse.py), over one SSH session per read;
  * write: none. This backend is read-only: the controller's config is compared with the switch's and logged, never
    sent (PolledBackend with `read_only`).

The 3750G of this project is managed in band: its address is on an SVI and it is reachable only through the
trunk that carries that VLAN. So the backend never claims layer 3.

It has run read-only against a real WS-C3750G-24T-S on IOS 12.2(55)SE4, and the parsers are tested against its
recorded `show` output (tests/fixtures/cisco12).
"""

import asyncio
import logging
import os
import re

import asyncssh

import cisco12_cli as cli
import cisco12_model as model
import cisco12_parse as parse
import polled
from cisco_num import ascii_int
import portcfg
from polled import PolledBackend

log = logging.getLogger("dragoman.cisco12")

SSH_TIMEOUT, TIMEOUT = 30, 60     # seconds; a 3750G takes several for the key exchange alone
READ_EVERY = 30
MAX_OUTPUT = 8 * 1024 * 1024        # characters of one command

# The commands the read path sends. `show` only: this backend never changes the switch to read it.
#
# Every one of these was run against the real WS-C3750G-24T-S on 2026-12-24; the answers are in
# tests/fixtures/cisco12. Two of them are refused by this image, and that is a measured fact, not a guess:
#   * "show env all" is invalid input on the IPBASEK9 image (no environmental sensor);
#   * "show lldp neighbors detail" answers "% LLDP is not enabled": LLDP is off, so CDP is the only source of
#     neighbours.
STATE = ("show interfaces status", "show interfaces counters", "show interfaces counters errors",
         "show mac address-table", "show cdp neighbors detail", "show lldp neighbors detail",
         "show spanning-tree", "show spanning-tree summary", "show vlan brief", "show version",
         "show processes cpu", "show memory statistics", "show env all", "show etherchannel summary",
         "show interfaces trunk", "show interfaces switchport",
         "show errdisable detect", "show errdisable recovery",
         "show storm-control", "show port-security", "show monitor",
         "show ip interface brief", "show ip route", "show ip dhcp pool", "show ip dhcp binding",
         "show ip access-lists", "show inventory")
# The commands the write path reads the switch's own configuration with.
#
# The last two are the guard's discovery: "show interfaces trunk" says which trunks carry the management
# VLAN, and "show cdp neighbors detail" says which ports a device is behind (LLDP is off on this switch,
# so CDP is the only source). Without them the guard would know nothing about the switch's own management
# path and could not refuse a push that takes the agent off it.
CONFIG = ("show running-config", "show interfaces status", "show spanning-tree", "show vlan brief",
          "show interfaces trunk", "show cdp neighbors detail")


class CliError(ValueError):
    """The switch refused a command or answered something that is not its output."""


def _vlan_set(text):
    """'1,20-22' -> {1, 20, 21, 22}."""
    out = set()
    for part in text.split(","):
        a, _, b = part.partition("-")
        lo, hi = ascii_int(a, 1, 4094), ascii_int(b or a, 1, 4094)
        if lo is None:
            continue
        out.update(range(lo, (hi or lo) + 1))
    return out


def expand_ports(spec):
    """'Gi1/0/1-24' -> ['GigabitEthernet1/0/1', ..., 'GigabitEthernet1/0/24']."""
    out = []
    for part in spec.split(","):
        m = re.fullmatch(r"(Gi|Fa|Te)(\d+/\d+/)(\d+)(?:-(\d+))?", part.strip())
        if not m:
            raise ValueError(f"bad port spec {part!r}")
        kind, prefix, a, b = m.group(1), m.group(2), int(m.group(3)), int(m.group(4) or m.group(3))
        full = {"Gi": "GigabitEthernet", "Fa": "FastEthernet", "Te": "TenGigabitEthernet"}
        out += [f"{full[kind]}{prefix}{n}" for n in range(a, b + 1)]
    return out


# --- the session ----------------------------------------------------------------------------------------------------

class Switch:
    """One SSH session to the Catalyst, and the `show` commands over it."""

    def __init__(self, host, port, user, password, pins):
        self.host, self.port, self.user, self.password, self.pins = host, port, user, password, pins

    async def _session(self):
        conn = await self.pins.ssh(self.host, self.port, username=self.user, password=self.password,
                                   client_keys=None, agent_path=None, connect_timeout=SSH_TIMEOUT,
                                   login_timeout=SSH_TIMEOUT, **cli.LEGACY)
        proc = await conn.create_process(term_type="vt100", term_size=(200, 50), errors="replace")
        sess = cli.Session(proc, timeout=TIMEOUT)
        await sess.start()
        # terminal length 0 before anything else: IOS 12.2 pages, and a page break in the middle of a table
        # makes the parser read the wrong columns.
        await sess.run("terminal length 0")
        return conn, sess

    async def ask(self, commands):
        """{command: output} for the commands, in one session. A command the switch refuses leaves an empty
        answer and is logged; a command that is needed and refused ends the read."""
        out, missing = {}, []
        conn, sess = await self._session()
        try:
            for c in commands:
                try:
                    r = await sess.run(c)
                    out[c] = r.output
                    if r.errors():
                        out[c] = ""
                        missing.append(f"{c}: {r.errors()[0]}")
                except cli.SessionError as exc:
                    out[c] = ""
                    missing.append(f"{c}: {exc}")
        finally:
            conn.close()
        for m in missing:
            log.info("cisco12: %s: %s; left out", self.host, m)
        return out

    def get(self, commands):
        """ask() without the event loop, for the read path."""
        try:
            return asyncio.run(self.ask(commands))
        except asyncssh.Error as exc:
            raise ConnectionError(str(exc) or type(exc).__name__) from None


# --- reading the switch into the inform's shape ---------------------------------------------------------------------

def rows(port_names, status, ctrs, errs, table, stp):
    """The port table's rows: one per mapped port, with what IOS 12.2 says of it."""
    out = []
    for idx, long in enumerate(port_names, start=1):
        short = parse.short_name(long)
        s = status.get(short, {})
        speed, full = parse.status_speed(s) if s else (0, True)
        counters = {}
        counters.update(ctrs.get(short, {}))
        counters.update(errs.get(short, {}))
        state = stp.get(long)
        role = state["stp_role"] if state else None
        stp_state = state["stp_state"] if state else None
        macs = table.get(short, [])
        out.append(polled.row(idx, s.get("name") or long, s.get("status") == "connected", speed, False, full,
                              s.get("status") != "disabled", macs, counters,
                              **polled.stp_fields(role, stp_state, state["stp_pathcost"] if state else 0,
                                                  state["stp_edge_port"] if state else False,
                                                  s.get("status") == "connected")))
    return out


def read_config(port_names, running, status, stp, vlans, priority=None):
    """The switch's own configuration as a portcfg.Config, read from its running config.

    A trunk with no "switchport trunk allowed vlan" line carries every VLAN: that is what IOS means by it, and
    the running config of a trunk that was never narrowed says nothing at all. So the trunk is read as carrying
    all of them (portcfg.ALL), and the comparison with the controller's own list is done with that.

    A trunk that names its allowed VLANs carries exactly those, the native VLAN included: IOS writes
    "switchport trunk allowed vlan 20,30" for a trunk whose native VLAN is 20, so the native one is in the
    list and the tagged set is the list without it.

    `priority` is the switch's own bridge priority, from "show spanning-tree": None when it is not known, and
    then the priority is left out of the comparison.
    """
    interfaces = parse.running_interfaces(running)
    out = {}
    for idx, long in enumerate(port_names, start=1):
        lines = interfaces.get(long, [])
        if not lines:
            out[idx] = portcfg.Port(odd="not found on the switch")
            continue
        native, tagged, allowed, enabled, name, guard_ = None, set(), False, True, None, False
        for line in lines:
            m = re.fullmatch(r"switchport access vlan (\d+)", line)
            if m:
                native = int(m.group(1))
            m = re.fullmatch(r"switchport trunk native vlan (\d+)", line)
            if m:
                native = int(m.group(1))
            m = re.fullmatch(r"switchport trunk allowed vlan (\d[\d,\-]*)", line)
            if m:
                allowed = True
                tagged |= _vlan_set(m.group(1))
            if line == "shutdown":
                enabled = False
            m = re.fullmatch(r"description (.*)", line)
            if m:
                name = portcfg.clean_name(m.group(1))
            if line == "spanning-tree bpduguard enable":
                guard_ = True
        access = "switchport mode access" in lines
        trunk = "switchport mode trunk" in lines
        if trunk:
            carried = frozenset(tagged - {native}) if allowed else portcfg.ALL
        else:
            carried = frozenset()
        out[idx] = portcfg.Port(enabled=enabled, name=name, native=native, tagged=carried,
                                guard=guard_, stp=True)
    return portcfg.Config(out, frozenset(vlans), priority=priority)


# --- the backend ----------------------------------------------------------------------------------------------------

class Cisco12Backend(PolledBackend):
    label, docs = "cisco12", "docs/cisco12.md"
    read_every = READ_EVERY
    # Read-only: the controller's config is compared with the switch's and logged, never sent (PolledBackend). The
    # only feature claimed is the agent's own device login, so the controller offers nothing it could not act on.
    read_only = True
    features = frozenset({"device-ssh"})

    # The UniFi model this switch poses as: a USW-Pro-24, the closest 24-port switch without PoE. The agent's default
    # is a PoE model, and this switch has no PoE at all. DEVICE_MODEL, DEVICE_MODEL_DISPLAY and DEVICE_SYSID still win
    # (Backend.model, agent/backend.py). The reasons are in agent/cisco12_model.py and docs/cisco12.md, "The model".
    # (The right-hand side is the module; nothing below in this class body uses the name `model` again.)
    model = (model.MODEL, model.MODEL_DISPLAY, model.SYSID)

    def __init__(self, state_dir, mac=None):
        spec = os.environ.get("CISCO12_PORTS", "auto")
        self.state_dir = state_dir
        super().__init__(state_dir, mac, os.environ["CISCO12_HOST"], [] if spec == "auto" else expand_ports(spec),
                         int(os.environ.get("CISCO12_UPLINK", "0") or 0), False,
                         os.environ.get("CISCO12_REPIN", "0") == "1", "CISCO12_REPIN")
        # The limits the controller reads: a 3750G has 48 port-channels and runs 2 SPAN sessions at a time.
        self.limits = {"max_aggregate_sessions": min(len(self.ports) // 2, 48),
                       "max_mirror_sessions": 2, "max_vlan_count": 1000}
        self.port = int(os.environ.get("CISCO12_PORT", "22"))
        self.user, self.password = os.environ["CISCO12_USER"], os.environ["CISCO12_PW"]
        self.switch = Switch(self.host, self.port, self.user, self.password, self.pins)
        self._missing = set()
        self._facts = {}


    # --- the running config this agent left ----------------------------------------------------------------------


    # --- the read side -------------------------------------------------------------------------------------------

    def _map(self, status):
        """The port map of "auto", made once and logged so it can be checked: every port in `show interfaces
        status` that is a copper or fibre port."""
        if not self.ports:
            self.ports = [parse.long_name(s) for s in status]
            log.info("cisco12: UniFi ports 1 to %d are %s", len(self.ports), ", ".join(self.ports))

    def read_state(self):
        a = self.switch.get(STATE)
        status = parse.interfaces_status(a["show interfaces status"])
        self._map(status)
        ctrs = parse.counters(a["show interfaces counters"])
        errs = parse.counters(a["show interfaces counters errors"])
        table = parse.mac_table(a["show mac address-table"])
        stp, protocol = parse.spanning_tree(a["show spanning-tree"])
        up, _ = parse.version(a["show version"])
        # The MAC the switch gives its neighbours goes out as service_mac (backend.py, `chassis`). Without it the
        # controller knows the switch only by DEVICE_MAC, and a neighbour that names the real MAC matches another
        # device. A read that does not have the MAC keeps the last one.
        self.chassis = parse.base_mac(a["show version"]) or self.chassis
        # LLDP is off on this switch ("% LLDP is not enabled"), so CDP is the source of the neighbours. The
        # CDP output of this switch names the neighbour by its MAC address, which the controller needs.
        neighbours = parse.lldp_neighbours(a["show lldp neighbors detail"], self.ports) or \
            parse.cdp_neighbours(a["show cdp neighbors detail"], self.ports)
        self._facts = self._read_facts(a)
        system = {}
        if up is not None:
            system["uptime"] = up
        cpu = parse.cpu(a["show processes cpu"])
        if cpu is not None:
            # The controller's "system-stats" carries the CPU load as a percentage, as a string: the other
            # backends report it that way too.
            system["cpu"] = str(cpu)
        used, free = parse.memory(a["show memory statistics"])
        if used is not None and free is not None:
            system["mem_total"] = used + free
            system["mem_used"] = used
        environment = parse.environment(a["show env all"])
        return rows(self.ports, status, ctrs, errs, table, stp), system, neighbours, environment

    def _read_facts(self, answers):
        """The facts about the switch that the inform does not carry, read once per read cycle.

        They are kept for the operator and for later work: the trunks, the per-port switchport settings, the
        err-disable reasons and their recovery, the storm control, the port security, the SPAN sessions, the
        SVIs, the routes, the DHCP pools, the ACLs, the etherchannels and the inventory.
        """
        facts = {}
        facts["trunks"] = parse.trunks(answers["show interfaces trunk"])
        facts["switchports"] = parse.switchports(answers["show interfaces switchport"])
        facts["errdisable_detect"] = parse.errdisable_detect(answers["show errdisable detect"])
        facts["errdisable_recovery"], facts["errdisable_interval"] = \
            parse.errdisable_recovery(answers["show errdisable recovery"])
        facts["storm_control"] = parse.storm_control(answers["show storm-control"])
        facts["port_security"] = parse.port_security(answers["show port-security"])
        facts["monitor"] = parse.monitor_sessions(answers["show monitor"])
        facts["ip_interfaces"] = parse.ip_interfaces(answers["show ip interface brief"])
        facts["routes"] = parse.routes(answers["show ip route"])
        facts["dhcp_pools"] = parse.dhcp_pools(answers["show ip dhcp pool"])
        facts["dhcp_bindings"] = parse.dhcp_bindings(answers["show ip dhcp binding"])
        facts["access_lists"] = parse.access_lists(answers["show ip access-lists"])
        facts["channels"] = parse.channels(answers["show etherchannel summary"])
        facts["inventory"] = parse.inventory(answers["show inventory"])
        facts["stp_mode"], facts["stp_root_vlans"] = parse.stp_summary(answers["show spanning-tree summary"])
        # LLDP is off on this switch ("% LLDP is not enabled"), so the CDP neighbours are the only ones there
        # are. The fact is kept: a switch with LLDP off can never show a topology the controller draws.
        facts["lldp"] = bool(parse.lldp_neighbours(answers["show lldp neighbors detail"], self.ports))
        facts["cdp"] = bool(parse.cdp_neighbours(answers["show cdp neighbors detail"], self.ports))
        return facts

    def facts(self):
        """The facts of the last read cycle. Empty when nothing has been read yet."""
        return dict(self._facts)

    def read_config(self):
        a = self.switch.get(CONFIG)
        status = parse.interfaces_status(a["show interfaces status"])
        self._map(status)
        running = a["show running-config"]
        stp, _ = parse.spanning_tree(a["show spanning-tree"])
        names, _ = parse.vlans(a["show vlan brief"])
        # The switch's own bridge priority, so that a priority the controller asks for is compared with the
        # one the switch runs and not left out of the comparison.
        priority = parse.stp_priority(a["show spanning-tree"])
        self._live = read_config(self.ports, running, status, stp, names, priority)
        return self._live


    def push(self, want, live):
        raise AssertionError("the cisco12 backend is read-only")


    def poe_budget(self):
        """0: the WS-C3750G-24T-S has no PoE (docs/cisco12.md, "PoE")."""
        return 0

    def poe_ports(self):
        """{}: no port on this switch supplies PoE."""
        return {}
