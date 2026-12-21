"""Port state for the OpenWrt backend (docs/openwrt.md, "Port state"): switch.port.N.status and the forced
speed lines to one `config device` section per port netdev.

  status=disabled   option enabled '0' (netifd takes the port down); every other port is written enabled '1'
  forced speed      switch.port.N.autoneg=disabled with .speed and .duplex: netifd's own speed, duplex and autoneg
                    options, applied through ethtool. Forced 10/100/1000 on copper and 1000/10000 on an SFP+ cage
                    are autoneg '0'; 2500 on copper has no forced mode, so it is autoneg '1' with that speed
                    alone advertised. Any other speed is left on auto with a note.
  everything else   autoneg '1', so a port that was forced comes back to auto

The port's name (switch.port.N.name) has no place in UCI: a device section's `name` is the netdev, and there is no
description option, so names are not translated.
"""

import openwrt_ports as ports
import openwrt_uci as uci


def speed_options(p, idx, notes):
    """[(option, value)] for the speed, duplex and autoneg of one port."""
    kind = ports.PORTS[idx][1]
    if p.get("autoneg") != "disabled" or not p.get("speed"):
        return [("autoneg", 1)]
    try:
        speed = int(p["speed"])
    except ValueError:
        speed = None
    if speed not in ports.SPEEDS[kind]:
        notes.append(f"port {idx}: speed {p['speed']} not possible on {ports.netdev(idx)}; left on auto")
        return [("autoneg", 1)]
    full = p.get("duplex") == "enabled"
    if not full and speed > 100:
        notes.append(f"port {idx}: half duplex at {speed} is not possible; full duplex")
        full = True
    forced = not (kind == ports.COPPER and speed == 2500)
    return [("autoneg", 0 if forced else 1), ("speed", speed), ("duplex", 1 if full else 0)]


def lines(cfg, notes):
    """One device section per mapped port, in UniFi port order."""
    out = []
    for idx in sorted(ports.PORTS):
        p = cfg["ports"].get(idx, {})
        enabled = 0 if p.get("status") == "disabled" else 1
        out += uci.section(ports.netdev(idx), "device",
                           [("name", ports.netdev(idx)), ("enabled", enabled)] + speed_options(p, idx, notes))
    return out
