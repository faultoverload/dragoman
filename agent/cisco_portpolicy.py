"""Per-port policy and the device name for the Cisco backend (docs/cisco.md, "Port policy").

UniFi key (system_cfg)                       IOS-XE
switch.port.N.stormctrl.{bcast,mcast}        storm-control {broadcast,multicast} level ...
switch.port.N.stormctrl.ucast                logged only: UniFi's is unknown unicast, IOS's limits all unicast
switch.port.N.isolation                      switchport protected
switch.port.N.port-security(.mac.K)          switchport port-security, maximum, violation, mac-address
resolv.host.1.name                           hostname

render() only ever emits the lines that turn a feature on. Turning one off again is done by undo(), which
compares the lines last applied to a port with the lines wanted now, so nothing is sent for ports that never
had the feature and a MAC that left the list is removed by name. The drift check passes the switch's own lines
as `old`, so a policy line left on the switch is removed even when the record no longer knows it.
"""

import re

PPS_MAX = 1488095          # 1 Gbit/s of 64-byte frames; UniFi's own limit for "rate" is the same
# Not ucast: UniFi's is unknown-unicast storm control, IOS's `storm-control unicast` limits all unicast on the port
# (a 3850 has no unknown-unicast threshold). Translating it would throttle a server or uplink port to the rate.
STORM_KINDS = (("bcast", "broadcast"), ("mcast", "multicast"))
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
MAX_SECURE = 128           # lines of secure MAC x VLAN we are willing to send for one trunk port

# IOS keywords of the lines this module writes, for undo(): (regex of an applied line, command that removes it).
# A line whose family is still wanted with another value is overwritten by the new line and needs no removal.
_FAMILIES = (
    (re.compile(r"storm-control (broadcast|multicast|unicast) level"), lambda m, l: f"no storm-control {m.group(1)} level"),
    (re.compile(r"switchport protected$"), lambda m, l: "no switchport protected"),
    (re.compile(r"switchport port-security maximum"), lambda m, l: "no switchport port-security maximum"),
    (re.compile(r"switchport port-security violation"), lambda m, l: "no switchport port-security violation"),
    (re.compile(r"switchport port-security$"), lambda m, l: "no switchport port-security"),
    # The egress shaper's attachment (cisco_edgeport.py): removed before its policy-map goes, which IOS would refuse
    # afterwards ("% policy map ... not configured"). Other service policies are the operator's and left alone.
    (re.compile(r"service-policy output (unifi-egress-port\d+)$"), lambda m, l: f"no service-policy output {m.group(1)}"),
)
_MAC_LINE = re.compile(r"switchport port-security mac-address ")


def hostname(name):
    """UniFi's device name as an IOS hostname: letters, digits and hyphens, starting with a letter, ending with a
    letter or digit, at most 63 characters. UniFi already strips most of this; the rest is for safety, because
    the name becomes the CLI prompt that the agent's SSH session matches. None when nothing usable is left."""
    s = re.sub(r"[^A-Za-z0-9]+", "-", name or "")
    s = re.sub(r"^[^A-Za-z]+", "", s)[:63].rstrip("-")
    return s or None


def global_lines(cfg):
    name = cfg.get("hostname")
    h = hostname(name)
    return [f"hostname {h}"] if h else []


def _num(text, lo, hi):
    try:
        v = float(text)
    except (TypeError, ValueError):
        return None
    return v if lo <= v <= hi else None


def _storm(p, notes, idx):
    if p.get("stormctrl.status") != "enabled":
        return []
    kind = p.get("stormctrl.type", "rate")   # "rate" is packets per second, "level" a percentage of line rate
    lines = []
    for key, word in STORM_KINDS:
        if f"stormctrl.{key}" not in p:
            continue
        raw = p[f"stormctrl.{key}"]
        if kind == "rate":
            v = _num(raw, 0, PPS_MAX)
            text = f"pps {int(v)}" if v is not None and v == int(v) else None
        elif kind == "level":
            v = _num(raw, 0, 100)
            text = f"{v:g}" if v is not None else None
        else:
            v = text = None
        if text is None:
            notes.append(f"port {idx}: storm control {word} {raw!r} ({kind}) is out of range; skipped")
        else:
            lines.append(f"storm-control {word} level {text}")
    if "stormctrl.ucast" in p:
        notes.append(f"port {idx}: unknown-unicast storm control not translated: IOS's unicast storm control limits "
                     "all unicast")
    return lines


def _secure_macs(p, notes, idx):
    macs = []
    for k in sorted((k for k in p if re.fullmatch(r"port-security\.mac\.\d+", k)), key=lambda k: int(k.rpartition(".")[2])):
        mac = p[k].strip().lower()
        if MAC_RE.fullmatch(mac):
            if mac not in macs:
                macs.append(mac)
        else:
            notes.append(f"port {idx}: port-security MAC {p[k]!r} is not a MAC address; skipped")
    return macs


def port_lines(p, idx, native, tagged):
    """IOS lines for UniFi port idx's policy: (lines, notes). `native` and `tagged` are the port's VLANs."""
    notes = []
    lines = _storm(p, notes, idx)
    if p.get("isolation") == "enabled":
        lines.append("switchport protected")
    if p.get("port-security") == "enabled":
        macs = _secure_macs(p, notes, idx)
        if not macs:
            # IOS cannot say "no MAC allowed" (maximum 1 is the lowest), so an empty list is left open, loudly. A
            # disabled port carries exactly this (status=disabled, the web UI's combination): it is shut, not open.
            if p.get("status") != "disabled":
                notes.append(f"port {idx}: port security is on with no MAC addresses; not translated, the port stays open")
        else:
            # On a trunk a secure MAC is bound to one VLAN, so give each MAC every VLAN the port carries.
            vlans = [native] + tagged if tagged and native is not None else []
            if len(macs) * len(vlans) > MAX_SECURE:
                notes.append(f"port {idx}: {len(macs)} MACs x {len(vlans)} VLANs is too many; MACs bound to the native VLAN only")
                vlans = [native]
            macl = [f"switchport port-security mac-address {m}" + (f" vlan {v}" if vlans else "")
                    for m in macs for v in (vlans or [None])]
            # restrict drops what is not allowed and logs it, like UniFi; the default (shutdown) would err-disable.
            lines += [f"switchport port-security maximum {len(macl)}", "switchport port-security violation restrict"]
            lines += macl + ["switchport port-security"]   # enabled last: IOS refuses a maximum below the MACs held
    return lines, notes


def undo(old, new, canon=None):
    """Commands that remove the policy lines in `old` (the lines last applied to a port, or the lines the switch
    shows for it) that `new` no longer has. `canon` puts a list of lines into the form IOS shows them in
    (cisco_drift.canonical), so a line IOS rewrote (`level 10.00`, a dotted MAC) still counts as wanted.
    Secure MACs go first and the maximum last, since IOS rejects a maximum below the number of MACs held."""
    old, new = list(old or []), list(new)
    canon = canon or (lambda lines: lines)
    wanted = set(canon(new))
    macs, rest = [], []   # rest keeps the order of `old`, deduplicated
    for l, c in zip(old, canon(old)):
        if l in new or c in wanted:
            continue
        if _MAC_LINE.match(l):
            macs.append("no " + l)
            continue
        for rx, neg in _FAMILIES:
            m = rx.match(l)
            if m:
                cmd = neg(m, l)
                # Same family, other value (pps -> percent, new maximum): the new line overwrites it.
                if cmd not in rest and not any(rx.match(n) and neg(rx.match(n), n) == cmd for n in new):
                    rest.append(cmd)
                break
    return macs + sorted(rest, key=lambda c: c == "no switchport port-security maximum")   # stable: maximum last


# IOS says "Maximum is less than ..." or "Configuration rejected" without a leading "%".
ERROR_RE = re.compile(r"^(%|Configuration rejected|Maximum is less)")
