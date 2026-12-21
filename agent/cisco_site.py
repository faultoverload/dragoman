"""Site-wide switch settings and port disable for the Catalyst backend (docs/protocol.md "Site settings",
docs/cisco.md). Pure functions over the parsed system_cfg: no I/O, so the tests need no switch.

What is translated:
  port status=disabled      -> shutdown / no shutdown
  switch.jumboframes        -> system mtu 9198 / 1500
  switch.dhcp_snoop.status  -> ip dhcp snooping on the VLANs the switch carries, the uplink trusted
What is only logged: DHCP guard server addresses and 802.1X (no IOS equivalent worth guessing, or it needs a RADIUS
server the agent knows nothing of). IGMP snooping is cisco_multicast.py.
"""

import re

JUMBO_MTU = 9198      # the largest "system mtu" a 3850 accepts
DEFAULT_MTU = 1500


def parse(kv, vlans):
    """The site-wide part of system_cfg. `kv` is every key=value line, `vlans` the parse_cfg VLAN map
    (UniFi index -> {"id": ...})."""
    guard = sorted({kv[k] for k in kv if re.fullmatch(r"switch\.dhcp_guard\.\d+\.server", k)})
    return {"jumbo": kv.get("switch.jumboframes"), "dhcp_snoop": kv.get("switch.dhcp_snoop.status"),
            "dot1x": kv.get("switch.dot1x.status"), "dhcp_guard": guard}


def port_lines(p):
    """Interface lines for one UniFi port's settings. UniFi sends status=disabled for a port the admin switched
    off (and, with port security on, for one with an empty allowed-MAC list); an enabled port has no line."""
    return ["shutdown" if p.get("status") == "disabled" else "no shutdown"]


def site_lines(cfg, ifnames, uplink, trusted=None):
    """(global lines, late global lines, {interface: lines}, notes) for the site settings.

    `ifnames` maps UniFi port index -> interface name (port-channels too, under their own names), `uplink` is the
    UniFi index of the uplink or None, `trusted` the interface names DHCP snooping trusts (default: the uplink's;
    for an uplink in an aggregation, its port-channel and every member). Each setting renders in both its on and
    off form. Late lines go after the interface blocks, and the agent sends them only once the trusted port's
    block went through: DHCP snooping must not start before the uplink is trusted."""
    site = cfg["site"]
    g, late, per_if, notes = [], [], {}, []
    g.append(f"system mtu {JUMBO_MTU if site['jumbo'] == 'enabled' else DEFAULT_MTU}")
    vlan_ids = sorted({int(d["id"]) for d in cfg["vlans"].values()})
    if trusted is None:
        trusted = {ifnames[uplink]} if uplink in ifnames else set()
    snoop = site["dhcp_snoop"]
    if snoop == "enabled" and not trusted:
        # Without a trusted port snooping would drop every DHCP offer on the switch: keep it off.
        notes.append("DHCP snooping kept off: CISCO_UPLINK does not name a mapped port, so there is no port to trust")
        snoop = "disabled"
    if snoop == "enabled":
        for name in ifnames.values():
            per_if.setdefault(name, []).append("ip dhcp snooping trust" if name in trusted else "no ip dhcp snooping trust")
        # `ip dhcp snooping vlan` adds to IOS's list, so the list is cleared first and the late block is always
        # sent whole. No option 82: a plain DHCP server (not a relay) ignores or rejects requests that carry it.
        late += ["no ip dhcp snooping vlan 1-4094", f"ip dhcp snooping vlan {','.join(map(str, vlan_ids))}",
                 "no ip dhcp snooping information option", "ip dhcp snooping"]
    elif snoop is not None:
        for name in ifnames.values():
            per_if.setdefault(name, []).append("no ip dhcp snooping trust")
        late += ["no ip dhcp snooping", "no ip dhcp snooping vlan 1-4094", "ip dhcp snooping information option"]
    if site["dhcp_guard"]:
        notes.append(f"DHCP guard servers {', '.join(site['dhcp_guard'])} not translated: IOS trusts ports, not "
                     "server addresses (snooping with the uplink trusted is the nearest match)")
    if site["dot1x"] == "enabled":
        notes.append("802.1X not translated: needs RADIUS servers and per-port control the agent cannot derive")
    return g, late, per_if, notes

