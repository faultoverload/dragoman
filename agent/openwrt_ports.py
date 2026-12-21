"""Port map for the OpenWrt backend (docs/openwrt.md): UniFi port index -> the netdev OpenWrt names it.

One table, so the day the board file names the ports differently only this changes. Target: OpenWrt main, realtek
rtl930x, DSA, 24 copper ports (2.5G) as lan1-lan24 and two SFP+ cages as lan25-lan26. A UniFi index is the
position in the port table the agent reports, 1 first.
"""

COPPER, SFP = "copper", "sfp"

PORTS = {idx: (f"lan{idx}", COPPER if idx <= 24 else SFP) for idx in range(1, 27)}

# Speeds (Mbit/s) a port can be held to by the controller's forced speed (cisco.py's 10/100/1000 on a gigabit port).
# 2.5G BASE-T has no forced mode: it is held by advertising that speed alone, with autonegotiation on.
SPEEDS = {COPPER: (10, 100, 1000, 2500), SFP: (1000, 10000)}


def netdev(idx):
    """The netdev of UniFi port idx, or None for an index the table does not have."""
    return PORTS[idx][0] if idx in PORTS else None


def netdevs():
    """Every netdev in the table, in UniFi port order."""
    return [PORTS[idx][0] for idx in sorted(PORTS)]
