"""Real telemetry for the Cisco backend: what the Catalyst reports about itself, in UniFi's inform fields.

Everything here is read over RESTCONF (paths proven on IOS-XE 16.12.07, docs/cisco.md "Telemetry"):
  * interfaces: Cisco-IOS-XE-interfaces-oper, one read for every port (link, speed, duplex, flow control, MTU,
    counters, flap count);
  * environment: Cisco-IOS-XE-environment-oper (temperatures, fan and power-supply state);
  * transceivers: Cisco-IOS-XE-transceiver-oper (module identity and, where the module has them, DOM readings).
The parsers take the decoded JSON and nothing else, so tests feed them saved replies. A read that fails keeps the
last good answer; the next try waits for the cache to expire so a broken path cannot slow every inform.
"""

import logging
import re
import time

log = logging.getLogger("fakeswitch.cisco")

IF_PATH = "Cisco-IOS-XE-interfaces-oper:interfaces/interface"
# `fields` trims the reply to what is used: 1.9 s instead of 3 s on a 3850-24T, and well under the 6 s the old
# ietf-interfaces read took. Without a filter the reply carries IPv4/IPv6 statistics for every VLAN interface.
IF_FIELDS = "name;admin-status;oper-status;last-change;speed;mtu;statistics;ether-state"
ENV_PATH = "Cisco-IOS-XE-environment-oper:environment-sensors"
XCVR_PATH = "Cisco-IOS-XE-transceiver-oper:transceiver-oper-data"
ENV_TTL, XCVR_TTL = 30, 60

SPEEDS = {"speed-10mb": 10, "speed-100mb": 100, "speed-1gb": 1000, "speed-2500mb": 2500, "speed-5gb": 5000,
          "speed-10gb": 10000, "speed-25gb": 25000, "speed-40gb": 40000}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def parse_interfaces(data):
    """{interface name: facts} from interfaces-oper (the list may come back as one object for a single entry)."""
    items = data.get("Cisco-IOS-XE-interfaces-oper:interface", [])
    if isinstance(items, dict):
        items = [items]
    out = {}
    for i in items or []:
        s, e = i.get("statistics", {}), i.get("ether-state", {})
        out[i["name"]] = {
            "up": i.get("oper-status") == "if-oper-state-ready",
            "admin_up": i.get("admin-status", "if-state-up") == "if-state-up",
            # Whole seconds: the sub-second part differs on every read of the same, unchanged link.
            "last_change": i.get("last-change", "")[:19],
            "speed": SPEEDS.get(e.get("negotiated-port-speed")),   # None while down or not negotiated
            "speed_bps": _int(i.get("speed")),
            "full_duplex": e.get("negotiated-duplex-mode") != "half-duplex",
            "flowctrl": bool(e.get("enable-flow-control")),
            "mtu": _int(i.get("mtu")),
            "flaps": _int(s.get("num-flaps")),
            "stats": s,
        }
    return out


class LinkWatch:
    """link_down_count per port. The switch's own `num-flaps` stayed 0 on every port we saw (even one that had
    changed state), so the agent also counts: an up->down seen between two polls, or a `last-change` that moved
    on a port that was up before and still is (down and back up within one poll). The larger of the two is
    reported. Counts start at zero when the agent starts."""

    def __init__(self):
        self.last = {}     # name -> (up, last_change)
        self.count = {}

    def update(self, name, up, last_change, switch_flaps=0):
        prev = self.last.get(name)
        if prev is not None:
            was_up, was_change = prev
            if (was_up and not up) or (was_up and up and last_change != was_change):
                self.count[name] = self.count.get(name, 0) + 1
        self.last[name] = (up, last_change)
        return max(self.count.get(name, 0), switch_flaps)


def parse_environment(data):
    """Temperature, fans and power supplies from environment-sensors.

    The sensor list holds everything (a fan appears as a "temperature" sensor reading 0, so sensors are told apart
    by name). general_temperature is the hotter of the inlet and outlet air sensors; the ASIC hotspot reads about
    10 C higher but has its own, far higher, limits, so it only counts toward `overheating` (any sensor RED).
    A 3850 reports no fan speed (the platform-oper fan "speed" property reads "0C"), so no fan_level is derived."""
    sensors = data.get("Cisco-IOS-XE-environment-oper:environment-sensors", {}).get("environment-sensor", [])
    temps = [s for s in sensors if s.get("sensor-name") == "temperature" and not s.get("name", "").upper().startswith("FAN")]
    air = [s for s in temps if re.match(r"(inlet|outlet)", s.get("name", ""), re.I)] or temps
    fans = [(s["name"], s.get("state") == "Normal") for s in sensors if s.get("name", "").upper().startswith("FAN")]
    # A supply with no input is "Shutdown": normal on a switch with one of two supplies fitted.
    psus = [(s["name"], s.get("state", "")) for s in sensors if s.get("sensor-name") == "power"]
    env = {"has_temperature": bool(air), "has_fan": bool(fans), "fans_ok": all(ok for _, ok in fans), "psus": psus,
           "overheating": any(s.get("state") == "RED" for s in temps)}
    if air:
        env["general_temperature"] = int(max(_int(s.get("current-reading")) for s in air))
    return env


def _float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def compliance(pmd):
    """'SFP-10GBase-CX1' -> '10GBASE-CX1', the way UniFi writes a module's compliance."""
    pmd = re.sub(r"^(SFP\+?|XFP|QSFP\+?|QSFP28)-", "", pmd or "")
    return re.sub(r"Base", "BASE", pmd)


def parse_transceivers(data):
    """{interface name: sfp_* port fields} for every module present.

    DOM: a module without diagnostics (a DAC cable) reports 0.0 in every reading, and no real optic reads exactly
    0.0 C, so an all-zero set is left out rather than shown as a 0 C, 0 dBm module. No optic with DOM was
    available to prove the units: the powers are taken to be dBm and the bias current mA, as `show interfaces
    transceiver detail` prints them."""
    out = {}
    for t in data.get("Cisco-IOS-XE-transceiver-oper:transceiver-oper-data", {}).get("transceiver", []):
        if not t.get("present"):
            continue
        f = {"sfp_found": True, "sfp_vendor": t.get("vendor", ""), "sfp_part": t.get("vendor-part", ""),
             "sfp_serial": t.get("serial-no", ""), "sfp_rev": t.get("vendor-rev", ""),
             "sfp_compliance": compliance(t.get("ethernet-pmd"))}
        dom = {"sfp_temperature": _float(t.get("internal-temp")),
               "sfp_txpower": _float(t.get("output-power", {}).get("instant")),
               "sfp_rxpower": _float(t.get("input-power", {}).get("instant")),
               "sfp_current": _float(t.get("laser-bias-current", {}).get("instant"))}
        if any(dom.values()):
            f.update({k: round(v, 2) for k, v in dom.items()})
        out[t["name"]] = f
    return out


class Telemetry:
    """Reads and caches the telemetry for CiscoBackend; `rc` is its Restconf client."""

    def __init__(self, rc):
        self.rc = rc
        self.links = LinkWatch()
        self._cache = {}   # key -> (time, value)

    def _cached(self, key, ttl, read):
        t, val = self._cache.get(key, (0, None))
        if time.time() - t >= ttl:
            try:
                val = read()
            except Exception as exc:
                log.info("telemetry %s read failed (%s); keeping the last values", key, exc)
            self._cache[key] = (time.time(), val)
        return val

    def interfaces(self):
        """Fresh on every call: counters must be current. Raises if the read fails (the caller keeps old rows)."""
        return parse_interfaces(self.rc.get(f"{IF_PATH}?fields={IF_FIELDS}"))

    def environment(self):
        return self._cached("env", ENV_TTL, lambda: parse_environment(self.rc.get(ENV_PATH))) or {}

    def transceivers(self):
        return self._cached("xcvr", XCVR_TTL, lambda: parse_transceivers(self.rc.get(XCVR_PATH))) or {}
