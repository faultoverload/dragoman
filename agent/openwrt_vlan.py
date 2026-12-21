"""VLANs for the OpenWrt backend (docs/openwrt.md, "VLANs"): switch.vlan.* and switch.port.N.pvid to
`config bridge-vlan` sections on the bridge.

UniFi's port settings reach the device already resolved: each network's `mode` is the default for every port
(untagged for VLAN 1, tagged for the others, which is "Allow All"), `switch.vlan.N.port.P.mode` overrides it for
one port (untagged, tagged, exclude), and `switch.port.P.pvid` names the native VLAN. "Block All" arrives as
`exclude` on every network, so such a port is in no VLAN. The result per port is the native VLAN (untagged, the
port's PVID: `lanN:u*`) and the tagged ones (`lanN:t`), as cisco.port_vlans resolves them.
"""

import openwrt_ports as ports
import openwrt_uci as uci

BRIDGE_DEVICE = "switch"
VID_RANGE = range(1, 4095)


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


def membership(cfg, notes):
    """{vlan id: {netdev: "u*" or "t"}} for every VLAN the bridge carries. A VLAN no port is in stays, with no
    ports. A VLAN id outside 1-4094 is left out with a note; a native VLAN the controller has no network for
    (a pvid on a disabled network) is carried anyway, as the port needs it."""
    out = {}
    for d in cfg["vlans"].values():
        vid = int(d["id"])
        if vid in VID_RANGE:
            out.setdefault(vid, {})
        else:
            notes.append(f"VLAN {vid}: OpenWrt takes 1-4094; left out")
    for idx in sorted(cfg["ports"]):
        if ports.netdev(idx) is None:
            if cfg["ports"][idx].get("vlan_modes") or cfg["ports"][idx].get("pvid"):
                notes.append(f"port {idx}: not in the port map; VLANs not translated")
    for idx in sorted(ports.PORTS):
        dev = ports.netdev(idx)
        native, tagged = port_vlans(cfg, idx)
        if native is not None:
            if native in VID_RANGE:
                out.setdefault(native, {})[dev] = "u*"
            else:
                notes.append(f"port {idx}: native VLAN {native} outside 1-4094; port left without one")
        for vid in tagged:
            if vid in out:
                out[vid][dev] = "t"
    return out


def lines(cfg, notes):
    """The bridge-vlan sections, one per VLAN, lowest id first, each with its ports in UniFi port order."""
    flags = membership(cfg, notes)
    order = {ports.netdev(i): i for i in ports.PORTS}
    out = []
    for vid in sorted(flags):
        members = [f"{dev}:{flag}" for dev, flag in sorted(flags[vid].items(), key=lambda kv: order[kv[0]])]
        out += uci.section(f"vlan{vid}", "bridge-vlan",
                           [("device", BRIDGE_DEVICE), ("vlan", vid), ("ports", members)])
    return out
