"""Spanning tree for the OpenWrt backend (docs/openwrt.md, "Spanning tree"): switch.stp.* to the bridge's options.

  switch.stp.status    option stp '1' or '0' (written as the controller says; unlike the Catalyst, STP is turned off
                       when the controller turns it off)
  switch.stp.version   option stp_proto 'rstp' or 'stp', which netifd hands to a userspace STP daemon (mstpd); the
                       kernel's own STP is plain 802.1D. Left out when the controller sends nothing else.
  switch.stp.priority  option priority; multiples of 4096 up to 61440, as RSTP defines, otherwise left out
                       with a note

Per-port lines (edge, BPDU guard, STP off on a port) are not translated.
"""

PROTOS = ("stp", "rstp")


def priority(cfg, notes):
    """UniFi's bridge priority if RSTP can take it (multiples of 4096 up to 61440), else None."""
    raw = cfg.get("stp_priority")
    if not raw:
        return None
    try:
        n = int(raw)
    except ValueError:
        n = -1
    if n % 4096 or not 0 <= n <= 61440:
        notes.append(f"stp priority {raw} not possible on a bridge; left as is")
        return None
    return n


def options(cfg, notes):
    """[(option, value)] for the bridge section."""
    if cfg.get("stp_status") != "enabled":
        return [("stp", 0)]
    version = cfg.get("stp_version")
    if version is not None and version not in PROTOS:
        notes.append(f"stp version {version} not translated; left as the bridge's default")
        version = None
    return [("stp", 1), ("stp_proto", version), ("priority", priority(cfg, notes))]
