#!/usr/bin/env python3
"""The agent: a UniFi switch as far as the controller can tell (README.md).

It speaks the inform protocol (inform.py) like a real switch: it reports in with the default key until the
controller adopts it, takes the authkey and config the controller sends (setparam), then keeps reporting with
made-up but plausible port counters. Nothing here touches real hardware.

The payload copies the fields a real USW-Pro-24-PoE sends (captured from a live switch and decoded with
tools/decode-pcap.py); every identifying value is invented. State (key, cfgversion, the controller's
config texts) lives in STATE_DIR so an adoption survives a restart. Logs show message types and sizes only,
never a key or a config text.
"""

import json
import logging
import os
import random
import threading
import time
import urllib.error
import urllib.request

import capabilities
import cisco_lagmirror as lagmirror
import inform
import oneoff
import sshd
from devauth import DeviceAuth
from redact import redact

INFORM_URL = os.environ.get("INFORM_URL", "http://controller:8080/inform")
STATE_DIR = os.environ.get("STATE_DIR", "/state")
MAC = os.environ.get("FAKE_MAC", "02:4e:49:43:00:01").lower()     # locally administered, "NIC"
MODEL = os.environ.get("FAKE_MODEL", "US24PRO")
MODEL_DISPLAY = os.environ.get("FAKE_MODEL_DISPLAY", "USW-Pro-24-PoE")
VERSION = os.environ.get("FAKE_VERSION", "8.0.8.17876")
HOSTNAME = os.environ.get("FAKE_HOSTNAME", "lab-sw01")
SYSID = int(os.environ.get("FAKE_SYSID", "0")) or None   # the catalog's systemIdHexadecimal, as a number
# Port layout: copper ports first, then SFP+ cages; the last cage is the uplink. The copper defaults are a
# gigabit US24PRO port; a 2.5G port as a real USW Flex 2.5G reports it is media 2P5GE, caps 1048687, 2500.
COPPER_PORTS = int(os.environ.get("FAKE_COPPER_PORTS", "24"))
SFP_PORTS = int(os.environ.get("FAKE_SFP_PORTS", "2"))
COPPER_MEDIA = os.environ.get("FAKE_COPPER_MEDIA", "GE")
COPPER_CAPS = int(os.environ.get("FAKE_COPPER_CAPS", "1048623"))
COPPER_SPEED = int(os.environ.get("FAKE_COPPER_SPEED", "1000"))
NUM_PORTS = COPPER_PORTS + SFP_PORTS
# What the simulated switch claims (capabilities.FEATURES): by default what the Catalyst backend honours, so the
# controller sends the lab the same settings it sends a Catalyst. It configures nothing either way.
SIM_FEATURES = [f for f in os.environ.get("FAKE_FEATURES", ",".join(
    ("device-ssh", "stp", "stp-bpdu-guard", "stp-auto-edge", "storm-control", "storm-control-percent", "isolation",
     "port-security", "lacp", "jumbo", "dhcp-snooping", "igmp-snooping", "vlan-access", "vlan-tagging"))).split(",") if f]
FLAGS = inform.ENCRYPTED | inform.GCM | inform.ZLIB

log = logging.getLogger("fakeswitch")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
BOOT = time.time()
DEVICE = oneoff.Device(VERSION)   # locate flag, pretended upgrades
AUTH = DeviceAuth()               # the SSH login: factory until the controller's config names the site's


def load_state():
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"authkey": inform.DEFAULT_KEY, "cfgversion": "?", "adopted": False, "inform_url": INFORM_URL}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(state, fh, indent=1)
    os.replace(tmp, STATE_FILE)


def save_text(name, text):
    path = os.path.join(STATE_DIR, name)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        fh.write(text)


def kv(text):
    """key=value lines of a UniFi config text."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


class Ports:
    """The simulated backend: made-up traffic, a few ports 'connected', counters that only ever grow.
    A backend gives tick(), table() (the port table), system() (uptime/cpu/memory overrides), apply(system_cfg)
    and command(reply); cisco.CiscoBackend is the real-hardware one (FAKE_BACKEND=cisco)."""

    features = frozenset(SIM_FEATURES)
    limits = {"max_aggregate_sessions": NUM_PORTS // 2, "max_mirror_sessions": 1, "max_vlan_count": 1000}

    def system(self):
        return {}

    def lldp(self):
        return []

    def environment(self):
        """Top-level inform fields a backend reads for real (temperature, fan); a None value drops the field.
        {} keeps the made-up ones."""
        return {}

    def apply(self, system_cfg):
        # The simulated switch has no hardware to configure, but it reports aggregation back as a real one does.
        self.lags = lagmirror.lags(lagmirror.ports_from_text(system_cfg))

    def command(self, reply):
        pass

    def __init__(self):
        rnd = random.Random(MAC)
        self.up = {i for i in range(1, COPPER_PORTS + 1) if rnd.random() < 0.4} | {NUM_PORTS}
        self.poe = {i for i in self.up if i <= COPPER_PORTS and rnd.random() < 0.5}
        self.rate = {i: rnd.randint(2_000, 4_000_000) for i in range(1, NUM_PORTS + 1)}
        self.counters = {i: [0, 0, 0, 0] for i in self.rate}  # rx_bytes, tx_bytes, rx_packets, tx_packets
        self.last = time.time()
        self.lags = {}

    def tick(self):
        now = time.time()
        dt, self.last = now - self.last, now
        for i in self.up:
            rx = int(self.rate[i] * dt * random.uniform(0.5, 1.5))
            tx = int(self.rate[i] * dt * random.uniform(0.3, 1.2))
            c = self.counters[i]
            c[0] += rx; c[1] += tx; c[2] += rx // 800 + 1; c[3] += tx // 800 + 1

    def table(self):
        rows = []
        for i in range(1, NUM_PORTS + 1):
            sfp = i > COPPER_PORTS
            up = i in self.up
            rx_b, tx_b, rx_p, tx_p = self.counters[i]
            row = {
                "port_idx": i, "enable": True, "up": up, "media": "SFP+" if sfp else COPPER_MEDIA,
                "speed": (10000 if sfp else COPPER_SPEED) if up else 0, "full_duplex": True, "autoneg": not sfp,
                "speed_caps": 1048928 if sfp else COPPER_CAPS, "port_caps": 0, "is_uplink": i == NUM_PORTS,
                "flowctrl_rx": False, "flowctrl_tx": False, "jumbo": False, "anomalies": 0,
                "dot1x_mode": "unknown", "dot1x_status": "disabled", "link_down_count": 0,
                "rx_bytes": rx_b, "tx_bytes": tx_b, "rx_packets": rx_p, "tx_packets": tx_p,
                "rx_broadcast": rx_p // 200, "tx_broadcast": tx_p // 150, "rx_multicast": rx_p // 50,
                "tx_multicast": tx_p // 40, "rx_dropped": 0, "tx_dropped": 0, "rx_errors": 0, "tx_errors": 0,
                "stp_edge_port": not sfp, "stp_pathcost": (2000 if sfp else 20000) if up else 0,
                "stp_role": "designated" if up else "disabled", "stp_state": "forwarding" if up else "disabled",
                "stp_state_change_count": [{"change_count": 0, "mst": 0}],
                "mac_table": [], "mac_table_count": 0, "port_poe": not sfp,
                "poe_caps": 0 if sfp else 35,
            }
            if sfp:
                row["sfp_found"] = up
            else:
                on = i in self.poe
                row.update({"poe_mode": "auto", "poe_enable": on, "poe_good": on,
                            "poe_class": "Class 4" if on else "Unknown",
                            "poe_power": f"{random.uniform(4, 12):.2f}" if on else "0.00",
                            "poe_voltage": "54.10" if on else "0.00",
                            "poe_current": f"{random.uniform(80, 220):.2f}" if on else "0.00"})
            rows.append(row)
        return lagmirror.annotate(rows, self.lags)


def satisfaction(row):
    """(satisfaction, satisfaction_reason) as a UniFi switch scores a port, up or down: 100, less 10 (reason bit 1)
    once it has dropped packets, less 15 (bit 2) once it has counted errors. From disunified's sample of 30 switches
    (MIT; NOTICE), confirmed on a USW-Pro-24-PoE on Network 11.2 (down ports 100 or 90, up ports 100, 90 and 75)."""
    score, reason = 100, 0
    if row.get("rx_dropped", 0) + row.get("tx_dropped", 0) > 0:
        score, reason = score - 10, reason | 1
    if row.get("rx_errors", 0) + row.get("tx_errors", 0) > 0:
        score, reason = score - 15, reason | 2
    return score, reason


def with_environment(body, env):
    """Overlay what a backend really reads (temperature, fan, supply budget); a None value drops the made-up field."""
    body.update({k: v for k, v in env.items() if v is not None})
    for k in [k for k, v in env.items() if v is None]:
        body.pop(k, None)
    return body


def payload(state, ports, ip):
    now = time.time()
    table = ports.table()
    for row in table:
        row["satisfaction"], row["satisfaction_reason"] = satisfaction(row)
    real = ports.system()
    uptime = DEVICE.uptime(real.get("uptime", int(now - BOOT)), now)
    mem_total, mem_used = real.get("mem_total", 134217728), real.get("mem_used", 52428800)
    poe_used = sum(float(p.get("poe_power", 0)) for p in table)
    adopted = state["adopted"]
    serial = MAC.replace(":", "").upper()
    return with_environment({
        "mac": MAC, "serial": serial, "model": MODEL, "model_display": MODEL_DISPLAY,
        "version": DEVICE.version(state),
        "hostname": HOSTNAME, "ip": ip, "netmask": "255.255.255.0", "inform_url": state["inform_url"],
        "default": not adopted, "state": 2 if adopted else 1, "discovery_response": False,
        "cfgversion": state["cfgversion"], "cfgversion_effective": state["cfgversion"],
        "cfgversion_saved": state["cfgversion"],
        "architecture": "armv7l", "kernel_version": "3.6.5", "board_rev": 20, "bootrom_version": "usw-lab",
        "manufacturer_id": 61, "required_version": "4.3.22", "required_versions": ["4.3.22"],
        **({"sysid": SYSID} if SYSID else {}),
        "uptime": uptime, "time": int(now), "time_ms": int((now % 1) * 1000),
        "inform_min_interval": 15, "uplink": "eth0", "isolated": False, "internet": True,
        "has_fan": True, "fan_level": 40, "has_temperature": True, "general_temperature": 41,
        "has_speaker": False, "has_eth1": False, "overheating": False, "locating": DEVICE.locating,
        "dualboot": True,
        "total_max_power": 400, "poe_power_used": f"{poe_used:.2f}", "stp_priority": 32768,
        "root_switch": MAC, "port_table": table, "lldp_table": ports.lldp(), "mac_table": [],
        "if_table": [{"name": "eth0", "mac": MAC, "ip": ip, "netmask": "255.255.255.0", "up": True,
                      "full_duplex": True, "num_port": len(table),
                      "speed": next((p["speed"] for p in table if p.get("is_uplink") and p.get("speed")), 1000)}],
        "sys_stats": {"loadavg_1": "0.30", "loadavg_5": "0.25", "loadavg_15": "0.20",
                      "mem_total": mem_total, "mem_used": mem_used, "mem_buffer": 0},
        "system-stats": {"cpu": real.get("cpu") or f"{random.uniform(5, 15):.1f}",
                         "mem": f"{100 * mem_used / mem_total:.1f}", "uptime": str(uptime)},
        **caps_fields(ports),
    }, ports.environment())


def caps_fields(backend):
    """Capability claims for what the backend really does (capabilities.py). No udapi_version or udapi_caps: the
    agent runs no UDAPI config plane, and Network 10.6.109 stores the claims without them (docs/protocol.md)."""
    return capabilities.inform_fields(getattr(backend, "features", ()), **getattr(backend, "limits", {}))


def local_ip():
    if os.environ.get("FAKE_IP"):   # an address published for the agent, when the controller is outside Docker
        return os.environ["FAKE_IP"]
    import socket
    host = INFORM_URL.split("//", 1)[1].split("/", 1)[0].split(":")[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 8080))
        return s.getsockname()[0]


def post(url, body):
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/x-binary", "User-Agent": "AirControl Agent v1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read()


def record(reply, state):
    """Keep every non-noop reply for study: messages.jsonl (secrets redacted), and each system_cfg in full
    under cfg/ (mode 0600; it holds the device login hash) so successive versions can be diffed."""
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "cfgversion_before": state["cfgversion"],
             "reply": redact({k: v for k, v in reply.items() if k != "system_cfg"})}
    if "system_cfg" in reply:
        os.makedirs(os.path.join(STATE_DIR, "cfg"), mode=0o700, exist_ok=True)
        name = time.strftime("%Y%m%d-%H%M%S") + ".txt"
        save_text(os.path.join("cfg", name), reply["system_cfg"])
        entry["system_cfg_saved"] = name
    with open(os.path.join(STATE_DIR, "messages.jsonl"), "a") as fh:
        fh.write(json.dumps(entry) + "\n")


def handle(reply, state, backend):
    """Act on one controller reply; return the seconds to wait before the next inform."""
    kind = reply.get("_type")
    if kind == "noop":
        return int(reply.get("interval", 10))
    record(reply, state)
    if kind == "setparam":
        names = sorted(k for k in reply if not k.startswith("_"))
        log.info("setparam with %s", ", ".join(names))
        if "mgmt_cfg" in reply:
            mgmt = kv(reply["mgmt_cfg"])
            save_text("mgmt_cfg.txt", reply["mgmt_cfg"])
            if mgmt.get("authkey"):
                state["authkey"] = mgmt["authkey"]
                state["adopted"] = True
            if mgmt.get("cfgversion"):
                state["cfgversion"] = mgmt["cfgversion"]
            for key in ("mgmt.servers.1.url", "servers.1.url"):
                if mgmt.get(key):
                    state["inform_url"] = mgmt[key]
        for key in ("system_cfg", "port_cfg"):
            if key in reply and isinstance(reply[key], str):
                save_text(f"{key}.txt", reply[key])
                log.info("saved %s (%d lines)", key, reply[key].count("\n") + 1)
        if isinstance(reply.get("system_cfg"), str):
            AUTH.configure(reply["system_cfg"])
            try:
                backend.apply(reply["system_cfg"])
            except Exception as exc:   # a failed push must not stop the informs
                log.info("backend apply failed: %s", exc)
        save_state(state)
        log.info("adopted=%s cfgversion=%s", state["adopted"], state["cfgversion"])
        return 2
    if kind == "setdefault":
        log.info("controller asked for factory defaults: forgetting the adoption")
        state.update({"authkey": inform.DEFAULT_KEY, "cfgversion": "?", "adopted": False, "inform_url": INFORM_URL})
        save_state(state)
        AUTH.reset()
        DEVICE.note_restart()
        return 5
    if kind == "upgrade":
        wait = DEVICE.upgrade(reply, state)
        save_state(state)
        return wait
    if kind == "reboot":
        global BOOT
        if hasattr(backend, "reboot"):   # real hardware decides for itself (cisco: CISCO_ALLOW_RELOAD)
            if backend.reboot(reply):
                DEVICE.note_restart()
        else:
            log.info("reboot requested: uptime reset")
            BOOT = time.time()
            DEVICE.note_restart()
        return 10
    if kind == "cmd":
        log.info("cmd %s received", reply.get("cmd"))
        DEVICE.note_cmd(reply)
        backend.command(reply)
        return 5
    log.info("unhandled reply type %r (keys %s)", kind, sorted(reply))
    return 10


def console(backend):
    """The backend's CLI for an SSH login with the site's credentials, only with FAKE_CONSOLE=1. Off by default: the
    controller's debug console does not use it (that is WebRTC, cmd build-ssh-session), so it would only be a second
    way in."""
    return getattr(backend, "shell", None) if os.environ.get("FAKE_CONSOLE", "0") == "1" else None


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    # asyncssh logs each command in full at INFO, which would print the authkey from set-adopt.
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    os.makedirs(STATE_DIR, exist_ok=True)
    state = load_state()
    if os.environ.get("FAKE_BACKEND", "sim") == "cisco":
        from cisco import CiscoBackend
        ports = CiscoBackend(STATE_DIR)
    else:
        ports = Ports()
    lock = threading.Lock()
    adopt_now = threading.Event()

    def on_adopt(url, key):
        # Called from the SSH thread when the controller runs set-adopt / set-inform.
        with lock:
            state["inform_url"] = url
            if key:
                state["authkey"] = key
                state["adopted"] = True
            save_state(state)
        log.info("adoption over SSH: inform url set, new key %s", "received" if key else "not sent")
        adopt_now.set()

    saved = os.path.join(STATE_DIR, "system_cfg.txt")
    if state["adopted"] and os.path.exists(saved):
        # Re-apply the last config the controller sent (a backend that keeps no state of its own, or one whose
        # apply was off until now, gets the controller's settings without waiting for the next change).
        try:
            with open(saved) as fh:
                text = fh.read()
            AUTH.configure(text)
            ports.apply(text)
        except Exception as exc:
            log.info("backend apply at start failed: %s", exc)
    sshd.start(on_adopt, STATE_DIR, auth=AUTH, shell=console(ports), adopt_guard=getattr(ports, "adopt_guard", None))
    log.info("fake %s %s at %s, adopted=%s", MODEL, MAC, INFORM_URL, state["adopted"])
    wait = 1
    while True:
        adopt_now.wait(wait)   # an adoption cuts the wait short, as a real device informs at once
        adopt_now.clear()
        ports.tick()
        try:
            ip = local_ip()
            # Only the state copy needs the lock: building the payload reads the switch (seconds, at worst a
            # minute), and the SSH thread's adoption takes the same lock.
            with lock:
                snap = dict(state)
            body = json.dumps(payload(snap, ports, ip)).encode()
            packet = inform.encode(body, MAC, snap["authkey"], FLAGS)
            url = snap["inform_url"]
            status, raw = post(url, packet)
        except urllib.error.HTTPError as exc:
            # A controller answers 404 to a device it has not adopted yet; 400 often means a wrong key.
            log.info("inform: HTTP %s", exc.code)
            wait = 10
            continue
        except OSError as exc:
            log.info("inform failed: %s", exc)
            wait = 15
            continue
        if not raw:
            wait = 10
            continue
        try:
            _, reply_body = inform.decode(raw, state["authkey"])
        except inform.InformError:
            # Right after adoption the reply may still use the default key.
            _, reply_body = inform.decode(raw, inform.DEFAULT_KEY)
        wait = handle(json.loads(reply_body), state, ports)


if __name__ == "__main__":
    main()
