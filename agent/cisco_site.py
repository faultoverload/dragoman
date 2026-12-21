"""Site-wide switch settings and port disable for the Catalyst backend (docs/protocol.md "Site settings",
docs/cisco.md). Pure functions over the parsed system_cfg: no I/O, so the tests need no switch.

What is translated:
  port status=disabled      -> shutdown / no shutdown
  switch.jumboframes        -> system mtu 9198 / 1500
  switch.dhcp_snoop.status  -> ip dhcp snooping on the VLANs the switch carries, the uplink trusted
  switch.vlan.N.igmp_*      -> ip igmp snooping vlan N, immediate-leave, querier address (each also undone)
What is only logged: DHCP guard server addresses, 802.1X, IGMP report suppression and unknown
multicast flooding (no IOS equivalent worth guessing, or it needs a RADIUS server the agent knows nothing of).
"""

import re

JUMBO_MTU = 9198      # the largest "system mtu" a 3850 accepts
DEFAULT_MTU = 1500


def parse(kv, vlans):
    """The site-wide part of system_cfg. `kv` is every key=value line, `vlans` the parse_cfg VLAN map
    (UniFi index -> {"id": ...}); per-VLAN keys are filed under the VLAN id."""
    igmp = {}
    for k, v in kv.items():
        m = re.fullmatch(r"switch\.vlan\.(\d+)\.(igmp_snooping|igmp_fastleave|igmp_querier_status|igmp_querier)", k)
        if m and int(m.group(1)) in vlans:
            igmp.setdefault(int(vlans[int(m.group(1))]["id"]), {})[m.group(2)] = v
    guard = sorted({kv[k] for k in kv if re.fullmatch(r"switch\.dhcp_guard\.\d+\.server", k)})
    return {"jumbo": kv.get("switch.jumboframes"), "dhcp_snoop": kv.get("switch.dhcp_snoop.status"),
            "dot1x": kv.get("switch.dot1x.status"), "igmp": igmp, "dhcp_guard": guard}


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
    for vid, i in sorted(site["igmp"].items()):
        g += igmp_lines(vid, i, notes)
    if site["dot1x"] == "enabled":
        notes.append("802.1X not translated: needs RADIUS servers and per-port control the agent cannot derive")
    return g, late, per_if, notes


IGMP_RE = re.compile(r"(no )?ip igmp snooping vlan (\d+)( immediate-leave| querier address \S+)?")


def igmp_lines(vid, i, notes):
    """IGMP snooping lines for one VLAN, every setting in its on or off form. IOS keeps `immediate-leave` and
    `querier address` while snooping is off on the VLAN, and even after the VLAN is deleted (proven on 16.12), so
    turning snooping or the querier off negates them; each negation is accepted when nothing is set."""
    if "igmp_snooping" not in i:
        return []
    fast = f"ip igmp snooping vlan {vid} immediate-leave"
    querier = f"ip igmp snooping vlan {vid} querier address"
    if i["igmp_snooping"] != "true":
        return [f"no {fast}", f"no {querier}", f"no ip igmp snooping vlan {vid}"]
    out = [f"ip igmp snooping vlan {vid}", fast if i.get("igmp_fastleave") == "true" else f"no {fast}"]
    if i.get("igmp_querier_status") == "true" and i.get("igmp_querier"):
        out.append(f"{querier} {i['igmp_querier']}")
    else:
        if i.get("igmp_querier_status") == "true":
            notes.append(f"vlan {vid}: IGMP querier on without an address; not translated")
        out.append(f"no {querier}")
    return out


def igmp_undo(applied, desired):
    """Lines that return the IGMP settings of a VLAN the desired config no longer mentions (the VLAN was deleted,
    or the controller stopped sending its keys) to the IOS defaults, from the applied global lines."""
    keep = {m.group(2) for m in map(IGMP_RE.fullmatch, desired) if m}
    out = []
    for line in applied:
        m = IGMP_RE.fullmatch(line)
        if not m or m.group(2) in keep:
            continue
        neg, vid, sub = m.groups()
        if sub and not neg:
            out.append(f"no ip igmp snooping vlan {vid} {sub.split()[0]}{' address' if 'querier' in sub else ''}")
        elif neg and not sub:
            out.append(f"ip igmp snooping vlan {vid}")
    return out
