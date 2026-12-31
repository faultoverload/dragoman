"""A Cisco 300 series switch (SG300-10PP) behind the UniFi controller, over its SSH command line (docs/sg300.md).

Read-only: the agent shows the switch in UniFi and never changes it. `apply()` of the controller's config is compared with
the switch's own and logged (PolledBackend with `read_only`), and nothing but `show` commands is ever sent.

  read     `show interfaces status`, `show interfaces counters` (and the per-port form, for the error counters),
           `show mac address-table`, `show lldp neighbors`, `show vlan`, `show power inline`, `show system`,
           `show version`, `show cpu utilization` and `show running-config`

The parsers are in sg300_cli.py, where they are tested without a switch.
"""

import asyncio
import logging
import os
import re

import asyncssh
import asyncssh.connection as _asyncssh_connection

import polled
import portcfg
import sg300_cli
from backend import POE_8023AF
from polled import PolledBackend

log = logging.getLogger("dragoman.sg300")

# The 300 series answers a channel open with a maximum packet size of 128 bytes, and asyncssh refuses anything under 1 KiB
# ("Invalid maximum packet size"), which OpenSSH accepts. Found on the real switch on 2026-12-28. The limit is a module
# constant of asyncssh and not a setting of a connection, so it is lowered here, when this backend is loaded: a
# switch of another kind never loads this module (backends.make), and keeps asyncssh's own limit.
if getattr(_asyncssh_connection, "_MIN_ACCEPTED_MAX_PKTSIZE", 0) > 128:
    _asyncssh_connection._MIN_ACCEPTED_MAX_PKTSIZE = 128


SSH_TIMEOUT, TIMEOUT = 30, 60       # seconds
READ_EVERY = 30
MAX_OUTPUT = 8 * 1024 * 1024        # characters of one command
# The 300 series firmware of 1.4.x offers only these key exchanges and this host key type. They are behind the
# current ones, so a newer firmware never uses them; they are added, not replaced.
PRODUCTION_SSH_GAP = 3.0
SSH_GAP = PRODUCTION_SSH_GAP   # seconds between two connections to the switch (docs/sg300.md); a test sets it to 0
SSH_RETRIES = 3       # more tries for a connect the switch answered with text
LEGACY = {"kex_algs": "+diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1",
          "server_host_key_algs": "+ssh-rsa",
          "encryption_algs": "+aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc"}

# The commands that read the switch. Nothing else is ever sent by a read.
# Every command here is one the switch was measured to answer (the capture of 2026-12-24, in
# tests/fixtures/sg300/). The commands that firmware does not have are not here:
# `show interfaces description` (not in the CLI), `show power inline consumption` (not in the CLI),
# `show lldp neighbors detail` (wrong parameters), `show memory statistics` (unrecognized).
SHOW = {
    "status": "show interfaces status",
    "config": "show interfaces configuration",
    "counters": "show interfaces counters",
    "macs": "show mac address-table",
    "lldp": "show lldp neighbors",
    "vlans": "show vlan",
    "poe": "show power inline",
    "system": "show system",
    "version": "show version",
    "cpu": "show cpu utilization",
    "running": "show running-config",
    "cdp": "show cdp neighbors",
}

# The prompt of a privileged session: the switch's hostname, then "#". A user-level session ends with ">".
# The configuration modes of the 300 series put their name between the host name and the "#":
# "switchxxxxxx(config)#", "switchxxxxxx(config-if)#", "switchxxxxxx(config-vlan)#" (Cisco's "300 Series
# Managed Switches Command Line Interface Guide", release 1.4). So the mode is a part of the prompt, and
# the host name is what stands in front of it.
PROMPT = re.compile(r"(?:^|\n)([^\n]{1,120}?)\s*([#>])[ \t]*$")
# The mode in a prompt: the "(config)", "(config-if)", "(config-vlan)" and "(config-vlan-db)" of the 300
# series. The host name of the switch stands in front of it.
MODE = re.compile(r"\((?:config(?:-[a-z]+)*)\)\s*$")
# The switch asks for the user name and the password when the session starts, and again when it wants the
# privileged level ("login", or "enable" with a level-15 password).
ASK = re.compile(r"(user\s*name|user name|login|password|enter password)[ \t]*:[ \t]*$", re.I)
REFUSED = re.compile(r"^\s*%?\s*(invalid input|error|invalid command|unknown command|incomplete command|"
                     r"ambiguous|permission denied|not allowed|no such|unrecognized|wrong number of parameters|"
                     r"invalid range)", re.I | re.M)

# What a read may send: a `show` command, and the pager's own switch. Anything else is refused before it is written to the
# switch, so a command that changes it (`reload`, `shutdown`, `vlan 99`) cannot be sent by this backend, by mistake or on
# purpose.
READ = re.compile(r"show [a-z0-9][a-z0-9 .:/-]*|terminal datadump")



class CliError(ValueError):
    """The switch refused a command or answered something that is not its output."""





# --- the session ----------------------------------------------------------------------------------------------------

def clean(text):
    """Output as a terminal would show it: no control characters, no padding at the ends of the lines."""
    control = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x07\x0b\x0c\x0e-\x1f]")
    out = []
    for line in control.sub("", text).replace("\r\n", "\n").split("\n"):
        while "\b" in line:
            line = re.sub(r"[^\b]\b|^\b", "", line)
        out.append(line.rstrip())
    return "\n".join(out)





class Cli:
    """One login on an asyncssh process (anything with stdin.write and an async stdout.read).

    The 300 series takes the SSH login as "none" and asks for the user name and the password inside the
    session: the session opens with "User Name:", then "Password:", and only then does the switch give its
    prompt. So the login is answered here, before any command is sent.

    `password` is the session's own password (SG300_PW). `enable` is the password of the privileged level,
    when the switch asks for one after the login (SG300_ENABLE_PW); it is empty when the login is already
    privileged, which is what the switch did in the capture.
    """

    def __init__(self, proc, password="", timeout=TIMEOUT, enable=""):
        self.proc, self.password, self.timeout = proc, password, timeout
        self.enable = enable
        self.buf, self.host, self.privileged = "", None, False
        self.user = ""

    async def _until(self, found):
        """Read until found(clean text) is true; its value and the text."""
        while True:
            text = clean(self.buf)
            if (hit := found(text)):
                self.buf = ""
                return hit, text
            try:
                chunk = await asyncio.wait_for(self.proc.stdout.read(65536), self.timeout)
            except asyncio.TimeoutError:
                raise ConnectionError("the switch stopped answering") from None
            if not chunk:
                raise ConnectionError("the switch closed the session")
            self.buf += chunk
            if len(self.buf) > MAX_OUTPUT:
                raise CliError("endless output")

    def _prompt(self, text):
        m = PROMPT.search(text)
        if not m:
            return None
        # A prompt whose host name is not the switch's is another line that ends in "#".
        #
        # The configuration modes put their name between the host name and the "#"
        # ("switchxxxxxx(config)#"), so the name is taken off before the host is compared: the host of the
        # switch is what stands in front of the mode, and it is the same in every mode.
        host = MODE.sub("", m[1]).strip()
        if self.host is not None and host and host != self.host:
            return None
        return m

    async def start(self):
        """Get to a privileged prompt, answering the switch's own prompts for the login.

        The switch asks "User Name:" and "Password:" inside the session. Some firmware versions give a
        prompt first and ask again for the privileged level ("login"); both are answered here.
        """
        asked_user = False
        while True:
            hit, _ = await self._until(lambda t: self._prompt(t) or ASK.search(t))
            if hit.re is PROMPT:
                self.host = hit[1].strip()
                if hit[2] == ">":
                    # A user-level session: the switch asks again for a privileged one.
                    await self._elevate()
                    continue
                self.privileged = True
                break
            if not self.password:
                raise CliError("the switch asks for a login; set SG300_PW (docs/sg300.md)")
            if hit[1].lower().startswith("user") and not asked_user:
                asked_user = True
                self.proc.stdin.write(self.user + "\n")
            else:
                self.proc.stdin.write(self.password + "\n")
        # `terminal datadump` sends the whole output at once instead of paging it, and is the 300 series' own way of
        # turning the pager off.
        try:
            await self.run("terminal datadump")
        except CliError:
            log.debug("sg300: terminal datadump refused; the output is paged")

    async def _elevate(self):
        """Answer the switch's prompt for a privileged login: `login` asks a user name and a password.

        The password it wants here is the one of the privileged level (SG300_ENABLE_PW). When that variable is
        not set the session's own password is tried: some firmware asks for the same password twice.
        """
        self.proc.stdin.write("login\n")
        asked_user = False
        password = self.enable or self.password
        while True:
            hit, text = await self._until(lambda t: self._prompt(t) or ASK.search(t))
            if hit.re is PROMPT:
                if hit[2] == "#":
                    return
                raise CliError("the switch did not give a privileged session (SG300_ENABLE_PW)")
            if not password:
                raise CliError("the switch asks for a privileged login; set SG300_ENABLE_PW (docs/sg300.md)")
            if hit[1].lower().startswith("user") and not asked_user:
                asked_user = True
                self.proc.stdin.write(self.user + "\n")
            else:
                self.proc.stdin.write(password + "\n")

    async def run(self, command):
        """The command's output, without its echo and the prompt after it. Raises CliError when it is refused, or
        when it is not one that READ lets through (nothing is written to the switch then)."""
        if not READ.fullmatch(command):
            raise CliError(f"not sent, as this backend only reads: {command[:60]!r}")
        self.proc.stdin.write(command + "\n")

        def done(text):
            at = text.find(command)
            if at < 0:
                return None
            return self._prompt(text[at + len(command):])
        m, text = await self._until(done)
        out = text[text.find(command) + len(command):]
        out = out[:PROMPT.search(out).start()].strip("\n")
        if REFUSED.search(out[:400]):
            raise CliError(f"{command}: {out.strip().splitlines()[0][:100]}")
        return out






# --- what the switch says -------------------------------------------------------------------------------------------



def port_table(ports, status, descriptions, macs, counters, poe):
    """The inform's port table: one row per UniFi port."""
    rows = []
    for idx in ports:
        number = idx
        s = status.get(number, {})
        row = polled.row(number, descriptions.get(number) or sg300_cli.port_name(number),
                         bool(s.get("up")), int(s.get("speed") or 0), False,
                         bool(s.get("full", True)), bool(s.get("enabled", True)),
                         macs.get(number, []), counters.get(number, {}))
        p = poe.get(number)
        if p:
            # This firmware does not say what a port draws: there is no `show power inline consumption`, and
            # `show power inline gigabitethernet N` gives the port's limit and its counters, not its draw.
            # So the watts are not made up: they stay at zero, and the port's own state is what is known.
            row.update({"poe_mode": "auto" if p["enabled"] else "off", "poe_enable": bool(p["powered"]),
                        "poe_good": bool(p["powered"]), "poe_class": p["class"] or "Unknown",
                        "poe_power": "0.00", "poe_voltage": "0.00", "poe_current": "0.00"})
        rows.append(row)
    return rows






def config(ports, running, vlan_table):
    """The switch's own configuration as a portcfg.Config.

    The untagged VLAN of a port is read from `show vlan`, not only from the running config: a 300 series switch
    writes `switchport trunk native vlan N` only when N is not the default, so the running config of a switch
    whose ports carry VLAN 1 untagged says nothing about their native VLAN at all. Without this every port's native
    VLAN would read as the default one.
    """
    natives = sg300_cli.natives(vlan_table)
    out = {}
    for number in ports:
        entry = running.ports.get(number)
        if entry is None:
            out[number] = portcfg.Port(odd="not found on the switch")
            continue
        native = entry.get("native")
        if native is None and entry.get("mode") != "general":
            native = natives.get(number)
        tagged = set(entry.get("tagged") or ())
        untagged = set(entry.get("untagged") or ())
        if entry.get("mode") == "access":
            native = native if native is not None else 1
            tagged = set()
        else:
            # The native VLAN is untagged on the wire and is not listed as tagged.
            tagged -= {native} if native is not None else set()
        odd = ""
        if entry.get("mode") == "general":
            odd = "a general port (untagged in " + ",".join(map(str, sorted(untagged))) + ")"
        out[number] = portcfg.Port(enabled=not entry.get("shutdown", False),
                                   name=portcfg.clean_name(entry.get("name")),
                                   native=native, tagged=frozenset(tagged),
                                   edge="enabled" if entry.get("portfast") else "disabled" if entry.get("portfast") is False else "auto",
                                   guard=False, stp=entry.get("stp", True), odd=odd)
    vlans = set(running.vlans) | {v for v in vlan_table}
    return portcfg.Config(out, frozenset(vlans),
                          running.stp in (None, "rstp", "stp", "mst", "pvst"),
                          running.priority, None)

# --- the backend ----------------------------------------------------------------------------------------------------

class Sg300Backend(PolledBackend):
    label, docs = "sg300", "docs/sg300.md"
    # Read-only: the controller's config is compared with the switch's and logged, never sent (PolledBackend). The only
    # feature claimed is the agent's own device login, so the controller offers nothing the agent could not act on.
    read_only = True
    features = frozenset({"device-ssh"})
    read_every = READ_EVERY

    # The UniFi model this switch poses as when its ports are not known yet (before the first read, with SG300_PORTS=auto):
    # USLP8P, the USW Pro 8 PoE, which the controller draws with ten ports (eight copper and the two "plus" ports). That
    # is the shape of the SG300-10PP this was measured on. The controller's own device database (uidb.json) has it as
    #
    #     "USLP8P": {"name": "USW Pro 8 PoE", "names": {"sku": "USW-Pro-8-PoE"}, "type": "usw", "features": {"poe": true},
    #                "ports": {"standard": 8, "plus": [9, 10]}, "adoptability": "adoptable"}
    #
    # The system id is carried over from the SwOS backend in this repository, which adopts with exactly this triple
    # against a real controller (docs/swos.md); the public device database does not carry system ids.
    DEFAULT_MODEL = ("USLP8P", "USW-Pro-8-PoE", 60762)

    @property
    def model(self):
        """The UniFi model this switch poses as: the smallest one with at least as many ports as the switch has, as
        `discover.model_for()` chooses for the other backends. The controller refuses the port settings of a switch that
        has more ports than its model, so a 28-port SG300 cannot pose as a ten-port one. DEVICE_MODEL,
        DEVICE_MODEL_DISPLAY and DEVICE_SYSID still win (dragoman.model_identity)."""
        if not self.ports:
            return self.DEFAULT_MODEL
        import discover
        try:
            return tuple(discover.model_for(len(self.ports)))
        except discover.Stop:       # more ports than any model has: the agent's own default, and DEVICE_MODEL decides
            return None

    def __init__(self, state_dir, mac=None):
        spec = os.environ.get("SG300_PORTS", "auto")
        super().__init__(state_dir, mac, os.environ["SG300_HOST"], sg300_cli.expand_ports(spec),
                         int(os.environ.get("SG300_UPLINK", "0") or 0), False,
                         os.environ.get("SG300_REPIN", "0") == "1", "SG300_REPIN")
        self.port = int(os.environ.get("SG300_PORT", "22"))
        self.user = os.environ.get("SG300_USER", "")
        self.password = os.environ.get("SG300_PW", "")
        self.enable_password = os.environ.get("SG300_ENABLE_PW", "")
        # The switch answers a connection that follows the last one too closely with the text "Protocol mismatch." (one
        # in twenty; none in thirty connects 3 s apart): leave a gap between connections and try a failed one again.
        self.pins.ssh_gap, self.pins.ssh_retries = SSH_GAP, SSH_RETRIES
        # The PoE budget of the switch in watts, when the switch does not say it itself.
        self.poe_budget_watts = int(os.environ.get("SG300_POE_BUDGET", "0") or 0)
        # How long the agent waits for the switch to answer before it gives up on the session, in seconds.
        self.timeout = int(os.environ.get("SG300_TIMEOUT", "") or TIMEOUT)
        self._poe, self._nominal, self._consumed, self._missing = {}, None, None, set()

    # --- the session ------------------------------------------------------------------------------------------------
    async def _ask(self, commands, needed=()):
        """The output of each command, over one session."""
        out = {}
        async with self.pins.ssh(self.host, self.port, username=self.user, password=self.password or None,
                                 client_keys=[], agent_path=None, connect_timeout=SSH_TIMEOUT,
                                 login_timeout=SSH_TIMEOUT, **LEGACY) as conn:
            async with conn.create_process(term_type="vt100", term_size=(200, 0), errors="replace") as proc:
                cli = Cli(proc, self.password, timeout=self.timeout, enable=self.enable_password)
                cli.user = self.user
                await cli.start()
                for command in commands:
                    try:
                        out[command] = await cli.run(command)
                    except CliError as exc:
                        if command in needed:
                            raise
                        out[command] = ""
                        if command not in self._missing:
                            self._missing.add(command)
                            log.info("sg300: %s: %s; left out", self.host, exc)
        return out

    def _get(self, commands, needed=()):
        try:
            return asyncio.run(self._ask(commands, needed))
        except asyncssh.Error as exc:
            raise ConnectionError(str(exc) or type(exc).__name__) from None

    # --- read ------------------------------------------------------------------------------------------------------
    def read_state(self):
        # The descriptions come from the running config: this firmware has no `show interfaces description`
        # (the command is not in its CLI, and the capture of it is a "% Invalid input detected"). Sending
        # it and treating the refusal as fatal would fail the whole read on this switch.
        wanted = [SHOW["status"], SHOW["running"], SHOW["macs"], SHOW["lldp"], SHOW["poe"],
                  SHOW["system"], SHOW["version"], SHOW["counters"], SHOW["cpu"]]
        # The error counters are not in the all-ports table: they are in the per-port form of the counters command. They
        # are asked in the same session as the rest, one login for the read and not one per port. The very first read
        # with SG300_PORTS=auto does not know the ports yet, and asks for them in a second session.
        per_port = self._per_port()
        a = self._get(wanted + per_port, wanted[:2])
        status = sg300_cli.interfaces_status(a[SHOW["status"]])
        self._map(status)
        ports = list(self.ports)
        if not per_port:
            per_port = self._per_port()
            if per_port:
                a.update(self._get(per_port))
        descriptions = sg300_cli.descriptions(a[SHOW["running"]])
        macs = sg300_cli.mac_table(a[SHOW["macs"]])
        counters = sg300_cli.counters_all(a[SHOW["counters"]])
        counters = {number: counts for number, counts in counters.items() if number in ports}
        for number, command in zip(ports, per_port):
            try:
                got = sg300_cli.counters(a[command])
            except sg300_cli.SwitchError as exc:
                log.info("sg300: %s: %s; no error counters for port %d", self.host, exc, number)
                continue
            if number in got:
                counters.setdefault(number, {}).update(got[number])
        poe, nominal, consumed = sg300_cli.poe(a[SHOW["poe"]])
        self._poe, self._nominal, self._consumed = poe, nominal, consumed
        lldp = sg300_cli.lldp_neighbours(a[SHOW["lldp"]], ports)
        system = {}
        up = sg300_cli.uptime(a[SHOW["system"]]) or sg300_cli.uptime(a[SHOW["version"]])
        if up:
            system["uptime"] = up
        # The MAC the switch gives its neighbours goes out as service_mac (backend.py, `chassis`). Without it the
        # controller knows the switch only by DEVICE_MAC, and a neighbour that names the real MAC (the access
        # point's uplink, the Catalyst's LLDP entry for the port toward this switch) matches another device: the
        # access point is drawn under the Catalyst. A read that does not have the MAC keeps the last one.
        self.chassis = sg300_cli.chassis_mac(a[SHOW["system"]]) or self.chassis
        # The CPU load of `show cpu utilization`: the "five seconds" figure, in percent. The command is not
        # in the `needed` list, so a firmware that refuses it costs the figure and nothing else.
        cpu = sg300_cli.cpu_utilization(a[SHOW["cpu"]])
        if cpu is not None:
            system["cpu"] = str(cpu)
        rows = port_table(ports, status, descriptions, macs, counters, poe)
        return rows, system, lldp, {}

    def _per_port(self):
        """The per-port counters commands of the mapped ports, in the order of self.ports."""
        return [f"show interfaces counters {sg300_cli.port_name(number, long=True)}" for number in self.ports]

    def _map(self, status):
        """The port map of "auto", made once and logged so it can be checked."""
        if not self.ports:
            self.ports = sorted(status)
            log.info("sg300: UniFi ports 1 to %d are %s", len(self.ports),
                     ", ".join(sg300_cli.port_name(p) for p in self.ports))

    def read_config(self):
        wanted = [SHOW["running"], SHOW["vlans"], SHOW["status"]]
        a = self._get(wanted, wanted)
        running = sg300_cli.running_config(a[SHOW["running"]])
        vlan_table = sg300_cli.vlans(a[SHOW["vlans"]])
        status = sg300_cli.interfaces_status(a[SHOW["status"]])
        self._map(status)
        return config(self.ports, running, vlan_table)

    def push(self, want, live):
        raise AssertionError("the sg300 backend is read-only")

    # --- PoE -------------------------------------------------------------------------------------------------------
    def poe_ports(self):
        return {number: POE_8023AF for number in self._poe}

    def poe_budget(self):
        if self._nominal:
            return int(self._nominal)
        return self.poe_budget_watts

    def poe_status(self):
        """{port: what the switch says of the port's PoE}.

        The switch does not say what each port draws, only what the whole unit draws (`Consumed Power` of `show power
        inline`). The agent adds up the ports' watts into the controller's total, so that figure is shared among the
        ports that are powered, and the total is the switch's own. With one powered port the figure is exact; with
        more, each port's share is an estimate, which docs/sg300.md says.
        """
        powered = [number for number, state in self._poe.items() if state.get("powered")]
        share = self._consumed / len(powered) if self._consumed is not None and powered else None
        out = {}
        for number, state in self._poe.items():
            entry = dict(state)
            if share is not None and state.get("powered"):
                entry["poe_power"] = f"{share:.2f}"
            out[number] = entry
        return out

    def _poe_port(self, port):
        """The switch's port number of a UniFi port number."""
        if self.ports and 1 <= port <= len(self.ports):
            return self.ports[port - 1]
        return None

    # --- the controller's own messages -------------------------------------------------------------------------
    def cut_off(self):
        """Why the switch has no way to reach the controller although the agent reaches it, or None.

        This switch is managed IN BAND: the agent reaches it over the network, through the trunk to the
        switch above. So when that trunk's port is down, the agent cannot reach the switch either, and the
        controller would show the device as connected when the switch is in fact cut off. The agent then
        stops informing, as a real switch with its uplink unplugged would go silent.

        The uplink is the port `SG300_UPLINK` names; without it, the switch counts as cut off only when no
        port is up. Judged from the last port table, so a freshly started agent informs once.
        """
        rows = self._rows
        if not rows:
            return None
        if self.uplink:
            row = next((r for r in rows if r["port_idx"] == self.uplink), None)
            if row is not None and not row["up"]:
                return f"uplink port {self.uplink} (gi{self.uplink}) is down"
            return None
        if not any(r["up"] for r in rows):
            return "no port is up"
        return None

    # What the controller can ask of the switch. A read-only backend does none of it, and says so.
    def set_poe_mode(self, port, mode):
        log.info("PoE mode %s on port %d: not done, this backend is read-only", mode, port)
        return False

    def power_cycle(self, port):
        log.info("power-cycle port %d: not done, this backend is read-only", port)

    def clear_counters(self, port):
        log.info("clear counters %s: not done, this backend is read-only", port if port is not None else "(all)")

    def port_recovery(self, port):
        log.info("port-recovery port %d: not done, this backend is read-only", port)

    def reboot(self, reply):
        log.info("restart (%s) requested: not reloading %s, this backend is read-only", reply.get("reboot_type"), self.host)
        return False
