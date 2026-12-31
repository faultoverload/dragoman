"""Opt-in Easy Smart driver for the split tables on the TL-SG1024DE v2."""

import json
import logging
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

import polled
import tplink
import tplink_traffic as traffic

log = logging.getLogger("dragoman.tplink_v2")
PORTS = range(1, 25)
SPEEDS = {None: 1, (10, False): 2, (10, True): 3, (100, False): 4, (100, True): 5, (1000, True): 6}
PAGES = {
    ("POST", "/logon.cgi"),
    ("GET", "/Logout.htm"),
    ("GET", "/SystemInfoRpm.htm"),
    ("GET", "/PortStatisticsRpm.htm"),
    ("GET", "/PortSettingRpm.htm"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class LegacyWeb(tplink.Web):
    pages = PAGES

    def _request(self, method, path, form=None):
        require((method, path) in self.pages, "unexpected request")
        if method == "POST":
            form = {key: form[key] for key in ("username", "password", "logon")}
        else:
            require(form is None, "unexpected form")
        return super()._request(method, path, form)


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data if isinstance(data, bytes) else json.dumps(data).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def extract(page, pattern):
    m = re.search(pattern, page)
    require(m is not None, "missing switch field")
    return m[1]


def read_ports(get):
    page = get("PortStatisticsRpm.htm")
    blocks = [list(map(int, b.split())) for b in re.findall(r'var\s+tmp_info2?\s*=\s*"([0-9 ]+)"', page)]
    require(list(map(len, blocks)) == [96, 48], "invalid split statistics")
    data = blocks[0] + blocks[1]
    info = list(map(int, extract(get("PortSettingRpm.htm"), r'var\s+tmp_info\s*=\s*"([0-9 ]+)"').split()))
    require(len(info) == 144 and set(data[1::6]) <= {0, *tplink.SPEEDS}, "invalid port settings")
    settings = []
    for i in range(0, 144, 6):
        lag, on, speed, _, flow, _ = info[i : i + 6]
        require(on in (0, 1) and speed in SPEEDS.values() and flow in (0, 1), "invalid port")
        settings.append([on, speed, flow, lag])
    port = f"state:{info[1::6]} spd_act:{data[1::6]} spd_cfg:{info[2::6]}"
    counters = [n for i, n in enumerate(data) if i % 6 >= 2]
    return tplink.table(port, f"pkts:{counters}", 24), settings


def identity(get):
    info = get("SystemInfoRpm.htm").lower()
    require("tl-sg1024de 2.0" in info and "20151221" in info, "unexpected hardware or firmware")
    return extract(info, r"\b((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b")


class PortReader(polled.PolledBackend):
    label, docs = "tplink", "docs/tplink-v2.md"
    features = frozenset({"device-ssh"})
    read_only = True
    read_every = 30
    web_class = LegacyWeb

    def __init__(self, state_dir, mac=None):
        host = os.environ["TPLINK_HOST"]
        uplink = int(os.environ["TPLINK_UPLINK"])
        require(uplink in PORTS, "invalid uplink")
        super().__init__(
            state_dir,
            mac,
            host,
            [f"port{i}" for i in PORTS],
            uplink,
            not self.read_only and os.environ.get("TPLINK_APPLY") == "1",
            False,
            "",
        )
        self.root = Path(state_dir) / "sg1024de-v2"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.last_uplink = None
        self.web = self.web_class(host, int(os.environ.get("TPLINK_PORT", "80")), *tplink.login())

    def read_state(self):
        with self.web.visit() as get:
            identity(get)
            rows, _ = read_ports(get)
        self.telemetry(rows)
        return rows, {}, [], {}

    def telemetry(self, rows):
        up = rows[self.uplink - 1]
        snmp = None
        if os.environ.get("TPLINK_PEER") and up["up"]:
            try:
                snmp = traffic.peer(up["speed"])
                self.last_uplink = {k: snmp[k] for k in ("rx_bytes", "tx_bytes")}
            except (OSError, KeyError, ValueError, subprocess.TimeoutExpired):
                log.warning("uplink counters unavailable")
            # Repeat totals for UniFi only. The estimator must see the gap.
            if self.last_uplink is not None:
                up.update(self.last_uplink)
        else:
            self.last_uplink = None
        try:
            if traffic.enabled():
                traffic.update(rows, snmp, self.root / "estimates.json", save, self.uplink)
            if os.environ.get("TPLINK_LOCAL_SAMPLES") == "1":
                self.record_sample(rows, snmp)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError):
            log.warning("legacy telemetry unavailable")

    def record_sample(self, rows, snmp):
        path = self.root / "latest.json"
        last = json.loads(path.read_text()) if path.exists() else {}
        now = time.time()
        dt = now - last.get("time", now)
        data = {}
        for r in rows:
            i = str(r["port_idx"])
            old = last.get("ports", {}).get(i, {})
            item = {k: r[k] for k in ("speed", "up", "rx_packets", "tx_packets", "rx_errors", "tx_errors")}
            if 0 < dt < 300 and r["up"] and old.get("speed") == r["speed"]:
                for k in ("rx", "tx"):
                    delta = traffic.packets(old[k + "_packets"], r[k + "_packets"], r["speed"], dt)
                    item[k + "_pps"] = round(delta / dt, 3) if delta is not None else None
                    errors = r[k + "_errors"] - old[k + "_errors"]
                    item[k + "_errors_delta"] = errors if errors >= 0 else None
            data[i] = item
        if snmp and last.get("peer") and 0 < dt <= 150:
            for k in ("rx", "tx"):
                d = snmp[k + "_bytes"] - last["peer"][k + "_bytes"]
                snmp[k + "_mbps"] = round(d * 8 / dt / 1e6, 6) if 0 <= d <= dt * 126000000 else None
        sample = {"time": now, "ports": data, "peer": snmp}
        history = self.root / "history.jsonl"
        if history.exists() and history.stat().st_size > 4_000_000:
            history.replace(self.root / "previous.jsonl")
        with history.open("a") as f:
            f.write(json.dumps(sample) + "\n")
        save(path, sample)


class LegacySwitch(PortReader):
    def read_config(self):
        raise polled.NotCompared("monitoring only")

    def push(self, want, live):
        raise PermissionError("monitoring only")

    def _reconcile(self, drift=False):
        return True
