"""Cisco backend for the agent: a real Catalyst behind the UniFi controller (docs/cisco.md).

The agent keeps speaking UniFi's inform protocol; this backend supplies the truth behind it:
  * read: port state and counters (ietf-interfaces), MAC table, uptime and CPU over RESTCONF;
  * write: UniFi's system_cfg translated to IOS-XE commands and sent over SSH (running config only, never
    "write memory": saving is the operator's choice, and an unsaved push is undone by a power-cycle).

The Catalyst's own management port is never in the port map, so a translation cannot cut off its management.
Settings the translator does not handle yet are logged, not guessed. With CISCO_APPLY=0 it only logs the
commands it would send.
"""

import asyncio
import base64
import json
import logging
import os
import re
import ssl
import time
import urllib.parse
import urllib.request

import asyncssh

import cisco_telemetry

log = logging.getLogger("fakeswitch.cisco")

GE_CAPS, SFP_CAPS = 1048623, 1048928   # what a real US24PRO reports for a gigabit and an SFP+ port


def expand_ports(spec):
    """'Gi1/0/1-24,Te1/1/3-4' -> ['GigabitEthernet1/0/1', ..., 'TenGigabitEthernet1/1/4']."""
    full = {"Gi": "GigabitEthernet", "Te": "TenGigabitEthernet"}
    out = []
    for part in spec.split(","):
        m = re.fullmatch(r"(Gi|Te)(\d+/\d+/)(\d+)(?:-(\d+))?", part.strip())
        if not m:
            raise ValueError(f"bad port spec {part!r}")
        kind, prefix, a, b = m.group(1), m.group(2), int(m.group(3)), int(m.group(4) or m.group(3))
        out += [f"{full[kind]}{prefix}{n}" for n in range(a, b + 1)]
    return out


def parse_cfg(text):
    """The parts of UniFi's system_cfg the translator understands."""
    kv = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            kv[k.strip()] = v.strip()
    vlans = {}   # UniFi vlan index -> {"id": int, "mode": default membership}
    for k, v in kv.items():
        m = re.fullmatch(r"switch\.vlan\.(\d+)\.(id|mode|status)", k)
        if m:
            vlans.setdefault(int(m.group(1)), {})[m.group(2)] = v
    vlans = {i: d for i, d in vlans.items() if d.get("status", "enabled") == "enabled" and d.get("id")}
    ports = {}
    for k, v in kv.items():
        m = re.fullmatch(r"switch\.port\.(\d+)\.([\w.\-]+)", k)
        if m:
            ports.setdefault(int(m.group(1)), {})[m.group(2)] = v
        m = re.fullmatch(r"switch\.vlan\.(\d+)\.port\.(\d+)\.mode", k)
        if m:
            ports.setdefault(int(m.group(2)), {}).setdefault("vlan_modes", {})[int(m.group(1))] = v
    return {"vlans": vlans, "ports": ports, "stp_status": kv.get("switch.stp.status"),
            "stp_version": kv.get("switch.stp.version"), "stp_priority": kv.get("switch.stp.priority")}


def port_vlans(cfg, idx):
    """(native vlan id or None, sorted tagged vlan ids) for UniFi port idx."""
    p = cfg["ports"].get(idx, {})
    modes = p.get("vlan_modes", {})
    native, tagged = None, []
    for vi, d in cfg["vlans"].items():
        mode = modes.get(vi, d.get("mode"))
        if mode == "untagged":
            native = int(d["id"])
        elif mode == "tagged":
            tagged.append(int(d["id"]))
    if p.get("pvid"):
        native = int(p["pvid"])
    return native, sorted(set(tagged) - {native})


def render(cfg, port_names):
    """Desired IOS config: {"global": [lines], "<interface>": [lines]} for every mapped port."""
    out, notes = {}, []
    g = ["lldp run"]   # UniFi draws its topology from LLDP; IOS-XE has it off by default
    for d in sorted(cfg["vlans"].values(), key=lambda d: int(d["id"])):
        if int(d["id"]) != 1:
            g += [f"vlan {d['id']}"]
    if cfg["stp_status"] == "enabled":
        if cfg["stp_version"] in ("rstp", "stp"):
            g.append("spanning-tree mode rapid-pvst")
        if cfg["stp_priority"]:
            g.append(f"spanning-tree vlan 1-4094 priority {int(cfg['stp_priority'])}")
    out["global"] = g
    for idx, ifname in enumerate(port_names, start=1):
        p = cfg["ports"].get(idx, {})
        lines = []
        name = p.get("name", "")
        default_name = re.fullmatch(r"(Port|SFP\+?|SFP28) \d+", name or "")
        lines.append(f"description {name}" if name and not default_name else "no description")
        native, tagged = port_vlans(cfg, idx)
        if native is None:
            notes.append(f"port {idx}: no untagged VLAN in UniFi; left as is")
        elif not tagged:
            # Clear the trunk lines too, so a port that was a trunk reads as a plain access port.
            lines += ["switchport mode access", "switchport nonegotiate", f"switchport access vlan {native}",
                      "no switchport trunk native vlan", "no switchport trunk allowed vlan"]
        else:
            allowed = ",".join(str(v) for v in sorted(set(tagged) | {native}))
            # nonegotiate: no Cisco DTP frames toward UniFi switches, which do not speak it.
            lines += ["switchport mode trunk", "switchport nonegotiate", "no switchport access vlan",
                      f"switchport trunk native vlan {native}",
                      f"switchport trunk allowed vlan {allowed}"]
        if ifname.startswith("GigabitEthernet"):
            if p.get("autoneg") == "disabled" and p.get("speed"):
                if p["speed"] in ("10", "100", "1000"):
                    lines += [f"speed {p['speed']}", "duplex full" if p.get("duplex") == "enabled" else "duplex half"]
                else:
                    notes.append(f"port {idx}: speed {p['speed']} not possible on {ifname}; left on auto")
                    lines += ["speed auto", "duplex auto"]
            else:
                lines += ["speed auto", "duplex auto"]
        if p.get("opmode", "switch") != "switch":
            notes.append(f"port {idx}: opmode {p['opmode']} not translated yet")
        if p.get("stormctrl.status") == "enabled" or p.get("isolation") == "enabled":
            notes.append(f"port {idx}: storm control / isolation not translated yet")
        out[ifname] = lines
    return out, notes


def commands(desired, applied):
    """IOS commands that turn `applied` (the last config we pushed) into `desired`; only changed blocks."""
    cmds = []
    old_vlans = {l for l in applied.get("global", []) if l.startswith("vlan ")}
    new_vlans = {l for l in desired["global"] if l.startswith("vlan ")}
    if desired["global"] != applied.get("global"):
        cmds += [l for l in desired["global"] if l not in applied.get("global", [])]
        cmds += [f"no {l}" for l in sorted(old_vlans - new_vlans)]
    for ifname, lines in desired.items():
        if ifname != "global" and lines != applied.get(ifname):
            cmds += [f"interface {ifname}"] + [f" {l}" for l in lines] + [" exit"]
    return cmds


class Restconf:
    def __init__(self, host, user, password):
        self.base = f"https://{host}/restconf/data/"
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = ssl._create_unverified_context()   # the lab Catalysts' self-signed certificates

    def get(self, path):
        req = urllib.request.Request(self.base + path, headers={
            "Authorization": self.auth, "Accept": "application/yang-data+json"})
        with urllib.request.urlopen(req, timeout=20, context=self.ctx) as r:
            body = r.read()
        # A model with nothing to report (no transceivers fitted) answers 204 with an empty body.
        return json.loads(body) if body.strip() else {}


def _int(v):
    return cisco_telemetry._int(v)


def mbps(speed_bps):
    s = int(speed_bps or 0)
    return 10000 if s >= 10_000_000_000 else 1000 if s >= 1_000_000_000 else 100 if s >= 100_000_000 else 10 if s else 0


class CiscoBackend:
    def __init__(self, state_dir):
        self.host = os.environ["CISCO_HOST"]
        self.user = os.environ["CISCO_USER"]
        self.password = os.environ["CISCO_PW"]
        self.ports = expand_ports(os.environ["CISCO_PORTS"])
        self.apply_enabled = os.environ.get("CISCO_APPLY", "0") == "1"
        self.rc = Restconf(self.host, self.user, self.password)
        self.applied_file = os.path.join(state_dir, "cisco-applied.json")
        self._sys, self._sys_t, self._lldp = {}, 0, []
        self._rows = None
        self._psu = {}
        self.tel = cisco_telemetry.Telemetry(self.rc)
        log.info("cisco backend: %s, %d ports mapped, apply %s", self.host, len(self.ports),
                 "ON" if self.apply_enabled else "off (dry run)")

    # --- read side -------------------------------------------------------------------------------------
    def tick(self):
        pass

    def table(self):
        try:
            ifs = self.tel.interfaces()
        except Exception as exc:
            log.info("restconf read failed (%s); reporting the last port table", exc)
            return self._rows or []
        macs = self._macs()
        modules = self.tel.transceivers()
        rows = []
        for idx, name in enumerate(self.ports, start=1):
            i = ifs.get(name)
            s = i["stats"] if i else {}
            up = bool(i and i["up"])
            sfp = name.startswith("TenGigabitEthernet")
            mt = macs.get(name, [])
            cap = lambda k: _int(s.get(k))
            rows.append({
                "port_idx": idx, "name": name, "enable": i["admin_up"] if i else True, "up": up,
                "media": "SFP+" if sfp else "GE",
                # The negotiated speed; the interface's nominal one only when the negotiation is not reported.
                "speed": ((i["speed"] or mbps(i["speed_bps"])) if up else 0) if i else 0,
                "full_duplex": i["full_duplex"] if i else True, "autoneg": not sfp,
                "speed_caps": SFP_CAPS if sfp else GE_CAPS,
                "port_caps": 0, "is_uplink": False, "flowctrl_rx": bool(i and i["flowctrl"]),
                "flowctrl_tx": bool(i and i["flowctrl"]), "jumbo": bool(i and i["mtu"] > 1500),
                "anomalies": 0, "dot1x_mode": "unknown", "dot1x_status": "disabled",
                "link_down_count": self.tel.links.update(name, up, i["last_change"], i["flaps"]) if i else 0,
                "rx_bytes": cap("in-octets"), "tx_bytes": cap("out-octets"),
                "rx_packets": cap("in-unicast-pkts") + cap("in-broadcast-pkts") + cap("in-multicast-pkts"),
                "tx_packets": cap("out-unicast-pkts") + cap("out-broadcast-pkts") + cap("out-multicast-pkts"),
                "rx_broadcast": cap("in-broadcast-pkts"), "tx_broadcast": cap("out-broadcast-pkts"),
                "rx_multicast": cap("in-multicast-pkts"), "tx_multicast": cap("out-multicast-pkts"),
                "rx_dropped": cap("in-discards"), "tx_dropped": cap("out-discards"),
                "rx_errors": cap("in-errors"), "tx_errors": cap("out-errors"),
                "satisfaction": 100 if up else 0, "satisfaction_reason": 0, "stp_edge_port": False,
                "stp_pathcost": (2000 if sfp else 20000) if up else 0,
                "stp_role": "designated" if up else "disabled", "stp_state": "forwarding" if up else "disabled",
                "stp_state_change_count": [{"change_count": 0, "mst": 0}],
                "mac_table": mt, "mac_table_count": len(mt), "port_poe": False, "poe_caps": 0,
                # A cage with no module reports sfp_found false; a module's identity and DOM come from the switch.
                **(modules.get(name) or ({"sfp_found": False} if sfp else {})),
            })
        # The uplink (the port toward the gateway, whose speed UniFi shows for the device): CISCO_UPLINK names the
        # UniFi port; otherwise the up port that has learned the most MAC addresses, i.e. the one facing the network.
        fixed = int(os.environ.get("CISCO_UPLINK", "0") or 0)
        live = [r for r in rows if r["up"]]
        up = next((r for r in rows if r["port_idx"] == fixed), None) if fixed else \
            max(live, key=lambda r: r["mac_table_count"], default=None)
        if up:
            up["is_uplink"] = True
        self._rows = rows
        return rows

    def _macs(self):
        """Dynamic MAC entries per interface from the switch's MAC table (best effort)."""
        out = {}
        try:
            data = self.rc.get("Cisco-IOS-XE-matm-oper:matm-oper-data")
            for table in data.get("Cisco-IOS-XE-matm-oper:matm-oper-data", {}).get("matm-table", []):
                for e in table.get("matm-mac-entry", []):
                    # The MAC table names ports short ("Gi1/0/11"); the interface list names them long.
                    port = re.sub(r"^Gi(?=\d)", "GigabitEthernet", re.sub(r"^Te(?=\d)", "TenGigabitEthernet", e.get("port", "")))
                    if "dynamic" in str(e.get("mat-addr-type", "")).lower():
                        out.setdefault(port, []).append({"mac": e.get("mac", "").lower(), "vlan": int(table.get("vlan-id-number", 0) or 0),
                                                         "static": False, "age": 0, "uptime": 0})
        except Exception:
            pass
        return out

    def environment(self):
        """Temperature and fan fields for the inform's top level (cached 30 s). Before the first successful read
        nothing is claimed: no sensor, no fan."""
        env = self.tel.environment()
        out = {"has_temperature": env.get("has_temperature", False), "has_fan": env.get("has_fan", False),
               "overheating": env.get("overheating", False),
               "general_temperature": env.get("general_temperature"),   # None drops the made-up value
               "fan_level": None,   # a 3850 reports no fan speed, so none is shown (docs/cisco.md)
               # No PoE on the tested Catalysts, and the supply rating is not a PoE budget.
               "total_max_power": 0}
        for name, state in env.get("psus", []):
            if self._psu.get(name) not in (None, state):
                log.info("%s: %s -> %s", name, self._psu[name], state)
            self._psu[name] = state
        return out

    def lldp(self):
        """LLDP neighbours as a UniFi switch reports them (lldp_table); UniFi draws its topology from the
        neighbour's chassis MAC. Refreshed with system() once a minute."""
        self.system()
        return self._lldp

    def _read_lldp(self):
        out = []
        try:
            d = self.rc.get("Cisco-IOS-XE-lldp-oper:lldp-entries")
            for intf in d.get("Cisco-IOS-XE-lldp-oper:lldp-entries", {}).get("lldp-intf-details", []):
                if intf.get("if-name") not in self.ports:
                    continue
                idx = self.ports.index(intf["if-name"]) + 1
                for n in intf.get("lldp-neighbor-details", []):
                    mac = n.get("chassis-id", "").replace(".", "")
                    if n.get("chassis-id-type") != "chassis-mac" or len(mac) != 12:
                        continue
                    out.append({"chassis_id": ":".join(mac[i:i + 2] for i in range(0, 12, 2)).upper(),
                                "is_wired": True, "local_port_idx": idx, "local_port_name": f"Port {idx}",
                                "port_descr": n.get("port-desc", ""), "port_id": n.get("port-id", "")})
        except Exception:
            pass
        return out

    def system(self):
        """Uptime, CPU and memory from the Catalyst, cached for a minute (best effort)."""
        if time.time() - self._sys_t < 60:
            return self._sys
        self._lldp = self._read_lldp()
        sys = {}
        try:
            d = self.rc.get("Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data")
            d = d.get("Cisco-IOS-XE-device-hardware-oper:device-system-data", {})
            boot = d.get("boot-time", "")
            if boot:
                bt = time.mktime(time.strptime(boot[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
                sys["uptime"] = max(0, int(time.time() - bt))
        except Exception:
            pass
        try:
            c = self.rc.get("Cisco-IOS-XE-process-cpu-oper:cpu-usage/cpu-utilization")
            sys["cpu"] = str(c.get("Cisco-IOS-XE-process-cpu-oper:cpu-utilization", {}).get("five-seconds", ""))
        except Exception:
            pass
        try:
            m = self.rc.get("Cisco-IOS-XE-memory-oper:memory-statistics")
            for st in m.get("Cisco-IOS-XE-memory-oper:memory-statistics", {}).get("memory-statistic", []):
                if st.get("name") == "Processor":
                    sys["mem_total"], sys["mem_used"] = int(st["total-memory"]), int(st["used-memory"])
        except Exception:
            pass
        self._sys, self._sys_t = sys, time.time()
        return sys

    # --- write side ------------------------------------------------------------------------------------
    def _applied(self):
        try:
            with open(self.applied_file) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def apply(self, system_cfg):
        desired, notes = render(parse_cfg(system_cfg), self.ports)
        for n in notes:
            log.info("translator: %s", n)
        cmds = commands(desired, self._applied())
        if not cmds:
            log.info("translator: nothing to change on %s", self.host)
            return
        log.info("translator: %d command lines for %s%s", len(cmds), self.host, "" if self.apply_enabled else " (dry run)")
        for c in cmds:
            log.info("  %s", c)
        if not self.apply_enabled:
            return
        out = asyncio.run(self._push(cmds))
        errors = [l for l in out.splitlines() if l.lstrip().startswith("%")]
        for e in errors:
            log.info("IOS: %s", e.strip())
        if errors:
            log.info("translator: %d IOS errors; the applied record keeps the old state, so it retries next time", len(errors))
            return
        with open(os.open(self.applied_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
            json.dump(desired, fh, indent=1)
        log.info("translator: applied to %s (running config only)", self.host)

    async def _push(self, cmds):
        async with asyncssh.connect(self.host, username=self.user, password=self.password, known_hosts=None,
                                    client_keys=None) as conn:
            proc = await conn.create_process(term_type="vt100", term_size=(200, 50))
            script = ["terminal length 0", "configure terminal"] + cmds + ["end"]
            out = ""
            for line in script:
                proc.stdin.write(line + "\n")
                out += await self._read(proc)
            proc.stdin.write("exit\n")
            return out

    @staticmethod
    async def _read(proc, timeout=15):
        buf = ""
        try:
            while True:
                chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout)
                if not chunk:
                    break
                buf += chunk
                if re.search(r"[\w\-]+(\([\w\-]+\))?[#>]\s*$", buf):
                    break
        except asyncio.TimeoutError:
            pass
        return buf

    def command(self, reply):
        log.info("cmd %s: not translated for Cisco yet", reply.get("cmd"))
