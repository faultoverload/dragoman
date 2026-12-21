"""The whole desired /etc/config/network state of the agent's part as `uci batch` text (docs/openwrt.md).

One bridge `switch` with VLAN filtering holds every mapped port; the translators (openwrt_vlan, openwrt_portstate,
openwrt_stp) write the rest. The text is the full state, not a difference: every section the agent owns is deleted
and written again (openwrt_uci), and openwrt_uci.stale() names the agent's sections the batch no longer writes.
"""

import openwrt_ports as ports
import openwrt_portstate as portstate
import openwrt_stp as stp
import openwrt_uci as uci
import openwrt_vlan as vlan


def bridge_lines(cfg, notes):
    """The bridge device: every mapped port as a member, VLAN filtering on, spanning tree from the controller."""
    return uci.section(vlan.BRIDGE_DEVICE, "device",
                       [("name", vlan.BRIDGE_DEVICE), ("type", "bridge"), ("vlan_filtering", 1),
                        ("ports", ports.netdevs())] + stp.options(cfg, notes))


def render(cfg):
    """(batch text, notes) for a parsed system_cfg (openwrt_cfg.parse). Order: port devices, the bridge, then its
    VLANs, so a section is never written before what it names."""
    notes = []
    out = portstate.lines(cfg, notes) + bridge_lines(cfg, notes) + vlan.lines(cfg, notes)
    return "\n".join(out) + "\n", notes
