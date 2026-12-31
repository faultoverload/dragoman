"""TL-SG1024DE v2 configuration translation and verified multi-port writes."""

import ast
import logging
import os
import re
import time
from copy import deepcopy
from urllib.parse import urlencode

import polled
import portcfg
import tplink
from tplink_v2 import (
    PORTS,
    SPEEDS,
    LegacyWeb,
    PortReader,
    extract,
    identity,
    read_ports,
    require,
    save,
)

log = logging.getLogger("dragoman.tplink_v2_write")
MODES = {code: speed for speed, code in SPEEDS.items()}


class ConfigWeb(LegacyWeb):
    pages = LegacyWeb.pages | {
        ("GET", "/" + name + "Rpm.htm")
        for name in ("Vlan8021Q", "Vlan8021QPvid", "PortMirror", "QosBandWidthControl")
    }
    writable = False

    def change(self, path, fields=None):
        require(self.writable, "writes disabled")
        return tplink.Web._request(self, "GET" if fields is None else "POST", path, fields)


def array(page, key):
    try:
        value = extract(page, r"var\s+" + key + r"\s*=\s*(\[[^\]]+\])")
        require(len(value) <= 8192 and "[" not in value[1:], "invalid switch array length")
        items = ast.literal_eval(value)
        require(
            type(items) is list and all(type(item) in (str, int) for item in items), "invalid switch array type"
        )
        return items
    except SyntaxError:
        raise ValueError("invalid switch array") from None


def members(text):
    require(isinstance(text, str) and len(text) <= 100, "invalid membership list")
    ports = set()
    if text != "--":
        for part in text.split(","):
            start, *rest = map(int, part.split("-"))
            end = (rest or [start])[0]
            require(len(rest) <= 1 and 1 <= start <= end <= 24, "invalid membership")
            ports.update(range(start, end + 1))
    return sorted(ports)


def vlan_table(get):
    page, pv = get("Vlan8021QRpm.htm"), get("Vlan8021QPvidRpm.htm")
    require(re.search(r"portNum\s*=\s*24;", page), "unexpected port count")
    ids, names = array(page, "qVIDs"), array(page, "qVNames")
    pvid = array(pv, "PVIDs")
    require(
        len(pvid) == 25 and pvid[0] == 0 and 0 < len(ids) <= 32 and len(ids) == len(names) == len(set(ids)),
        "invalid VLAN table",
    )
    require(all(type(n) is int for n in ids + pvid), "invalid VLAN or PVID type")
    table = {
        "pvid": pvid[1:],
        "names": dict(zip(map(str, ids), names)),
        "dot1q": bool(re.search(r"qEnable\s*=\s*1;", page)),
        "lag": any(array(page, "pTrukIDs")) or any(array(pv, "pTrukIDs")),
    }
    for kind, key in (("tag", "qVTagMems"), ("plain", "qVUnTagMems")):
        groups = [members(x) for x in array(page, key + "_str")]
        masks = array(page, key + "_map")
        # Build 20151221 reports zero in the default untagged mask, but lists all ports.
        if (
            kind == "plain"
            and ids
            and ids[0] == 1
            and groups
            and groups[0] == list(PORTS)
            and masks
            and masks[0] == 0
        ):
            masks[0] = (1 << 24) - 1
        require(
            len(groups) == len(ids) and [sum(1 << (i - 1) for i in g) for g in groups] == masks,
            "VLAN masks disagree",
        )
        table[kind] = dict(zip(map(str, ids), groups))
    return table


def extra(get):
    page = get("PortMirrorRpm.htm")

    def num(pattern):
        return int(extract(page, pattern + r"\s*(\d+)"))

    def mask(pattern):
        value = num(pattern)
        require(value < (1 << 24), "invalid mirror mask")
        return [i for i in PORTS if value & (1 << (i - 1))]

    dest = num(r"var mirroringport\s*=")
    active = num(r"mirror_enabled_set.state.value\s*=(?!=)")
    require(active in (0, 1), "invalid mirror state")
    rates = list(
        map(int, extract(get("QosBandWidthControlRpm.htm"), r'var tmp_info\s*=\s*"([0-9,]+)"').split(","))
    )
    require(len(rates) == 72, "invalid bandwidth table")
    return {
        "mirror": {"dest": dest if active else None, "rx": mask("var ingEnable ="), "tx": mask("var egrEnable =")},
        "limits": [rates[n : n + 2] for n in range(0, 72, 3)],
    }


def snapshot(get):
    mac = identity(get)
    rows, ports = read_ports(get)
    return rows, dict(mac=mac, ports=ports, **vlan_table(get), **extra(get))


def config(raw):
    require(raw["dot1q"], "turn on 802.1Q on the switch first")
    require(not raw["lag"] and not any(p[3] for p in raw["ports"]), "remove link aggregations first")
    require(
        raw["plain"].get("1") == list(PORTS) and not raw["tag"]["1"],
        "requires default untagged VLAN 1 on all ports",
    )
    vlans = frozenset(map(int, raw["names"]))
    for vid, name in raw["names"].items():
        require(
            1 <= int(vid) <= 4094 and isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,16}", name),
            "unsupported VLAN id or name",
        )
        if vid != "1":
            require(
                raw["plain"][vid] == [i for i in PORTS if raw["pvid"][i - 1] == int(vid)]
                and not set(raw["tag"][vid]).intersection(raw["plain"][vid]),
                "ambiguous native or tagged membership",
            )
    m = raw["mirror"]
    require(
        m == {"dest": None, "rx": [], "tx": []}
        or (m["dest"] in PORTS and len(m["rx"]) == 1 and m["rx"] == m["tx"] and m["dest"] not in m["rx"]),
        "unsupported mirror session",
    )
    ports = {}
    for i in PORTS:
        vid = raw["pvid"][i - 1]
        require(vid in vlans, "PVID missing from switch")
        on, speed, _, _ = raw["ports"][i - 1]
        ports[i] = portcfg.Port(
            enabled=bool(on),
            native=vid,
            tagged=frozenset(int(k) for k, g in raw["tag"].items() if i in g),
            speed=MODES[speed],
            egress=raw["limits"][i - 1][1],
            mirror=m["rx"][0] if m["dest"] == i else None,
        )
    return portcfg.Config(ports, vlans)


def target(raw, want):
    new = deepcopy(raw)
    for k in raw["names"]:
        if k != "1":
            new["plain"][k] = [i for i in PORTS if want.ports[i].native == int(k)]
            new["tag"][k] = [i for i in PORTS if int(k) in want.ports[i].tagged]
    new["mirror"] = {"dest": None, "rx": [], "tx": []}
    for i, p in want.ports.items():
        new["pvid"][i - 1] = p.native
        new["ports"][i - 1][:2] = [int(p.enabled), SPEEDS[p.speed]]
        new["limits"][i - 1][1] = p.egress
        if p.mirror is not None:
            new["mirror"] = {"dest": i, "rx": [p.mirror], "tx": [p.mirror]}
    return new


def mirror_ports(m):
    return set(m["rx"] + m["tx"] + [m["dest"]]) - {None}


def guard(old, new, allowed):
    # Check the whole table before a forward or compensating write, including the uplink.
    for key in ("mac", "names", "dot1q", "lag"):
        require(old[key] == new[key], "switch identity or VLAN layout changed")
    require(all(a[0] == b[0] for a, b in zip(old["limits"], new["limits"])), "ingress limit changed")
    require(all(a[2:] == b[2:] for a, b in zip(old["ports"], new["ports"])), "flow control or LAG changed")
    for key in ("ports", "limits", "pvid"):
        require(all(old[key][i - 1] == new[key][i - 1] for i in PORTS if i not in allowed), "another port changed")
    for key in ("tag", "plain"):
        for vid, g in old[key].items():
            require((set(g) ^ set(new[key][vid])) <= allowed, "another VLAN member changed")
    if old["mirror"] != new["mirror"]:
        require(
            (mirror_ports(old["mirror"]) | mirror_ports(new["mirror"])) <= allowed, "protected mirror endpoint"
        )


def membership(raw, k):
    return {i: 1 if i in raw["tag"][k] else 0 for i in raw["tag"][k] + raw["plain"][k]}


def move(web, get, old, new, allowed):
    # First widen each VLAN, then narrow. A removal may reset a PVID, so set PVIDs last.
    view = old
    for widen in (True, False):
        for k, name in old["names"].items():
            before, after = membership(old, k), membership(new, k)
            group = before | after if widen else after
            if membership(view, k) == group:
                continue
            fresh = vlan_table(get)
            require(all(view[key] == fresh[key] for key in fresh), "VLAN changed during edit")
            fields = {"qvlanid": k, "qvlanname": name}
            fields.update({f"tag_{i}": group.get(i, 2) for i in PORTS})
            web.change("/vlan_8021q_based_set.cgi?" + urlencode(fields))
            view = old | vlan_table(get)
            guard(view, new, allowed)
            require(membership(view, k) == group, "VLAN membership not confirmed")
    for i in sorted(allowed):
        vid = new["pvid"][i - 1]
        if view["pvid"][i - 1] != vid:
            web.change(f"/vlan_port_pvid_set.cgi?Pvid={vid}&portSelect_{i}={i}")


def send(web, get, old, new, allowed, up):
    require(up not in allowed, "protected uplink")
    guard(old, new, allowed)
    move(web, get, old, new, allowed)
    for i in sorted(allowed):
        n = i - 1
        if old["ports"][n] != new["ports"][n]:
            on, speed, flow, _ = new["ports"][n]
            web.change(
                "/port_setting.cgi",
                {"portid": i, "state": on, "speed": speed, "flowcontrol": flow, "apply": "Apply"},
            )
        if old["limits"][n] != new["limits"][n]:
            rx, tx = new["limits"][n]
            web.change("/qos_bandwidth_set.cgi", {"igrRate": rx, "egrRate": tx, "portid": i, "applay": "Apply"})
    a, b = old["mirror"], new["mirror"]
    if a != b:
        i = b["dest"]
        for j in set(a["rx"] + a["tx"]):
            web.change("/mirrored_enabled_set.cgi", {"mirroredport": j, "ingressState": 0, "egressState": 0})
        if b["dest"]:
            web.change("/mirror_enabled_set.cgi", {"state": 1, "mirroringport": i})
            web.change(
                "/mirrored_enabled_set.cgi", {"mirroredport": b["rx"][0], "ingressState": 1, "egressState": 1}
            )
        else:
            web.change("/mirror_enabled_set.cgi", {"state": 0})
    for _ in range(3):
        rows, actual = snapshot(get)
        if actual == new and rows[up - 1]["up"]:
            return
        time.sleep(0.5)
    raise ValueError("read-back mismatch")


def persist(web):
    reply = web.change("/savingconfig.cgi", {"action_op": "save"})
    require(re.search(r"""\btip\s*=\s*["']Operation successful\.["']""", reply), "save not confirmed")


class ManagedSwitch(PortReader):
    read_only = False
    web_class = ConfigWeb
    features = frozenset(
        {"device-ssh", "vlan-access", "vlan-tagging", "port-speed", "egress-rate-limit", "mirror"}
    )

    def __init__(self, state_dir, mac=None):
        require(os.environ.get("TPLINK_READ_ONLY", "0") != "1", "use the read-only driver")
        super().__init__(state_dir, mac)
        self.web.writable = self.apply_enabled
        self.limits.update(max_vlan_count=32, max_mirror_sessions=1)
        self.protect = portcfg.port_numbers(os.environ.get("TPLINK_PROTECT", ""))
        require(set(self.protect) <= set(PORTS), "invalid TPLINK_PROTECT port")
        self.pending = self.root / "pending.json"

    def read_config(self):
        with self.web.visit() as get:
            self.rows, self.raw = snapshot(get)
        self.live = config(self.raw)
        return self.live

    def fit(self, want, notes):
        vlans = self.live.vlans
        missing = want.vlans - vlans
        if missing:
            notes.append(f"VLANs {sorted(missing)} absent on switch, omitted until created there")
        ports = {}
        if want.priority is not None or not want.stp:
            notes.append("bridge settings are not managed on this switch")
        for i, p in want.ports.items():
            have = self.live.ports[i]
            if p.name or p.guard or p.edge != "auto" or not p.stp:
                notes.append(f"port {i}: names and spanning tree settings remain controller-only")
            p = p._replace(name=None, edge="auto", guard=False, stp=True)
            if not p.enabled or p.mirror is not None or p.native not in vlans:
                if p.enabled and p.mirror is None:
                    notes.append(f"port {i}: unavailable native VLAN, keeping live memberships")
                p = p._replace(native=have.native, tagged=have.tagged)
            else:
                tags = vlans - {p.native} if p.tagged == portcfg.ALL else p.tagged & vlans
                if 1 in tags:
                    notes.append(f"port {i}: VLAN 1 stays untagged on this firmware")
                p = p._replace(tagged=tags - {1})
            ports[i] = p
        return portcfg.Config(ports, vlans)

    def refused(self, want, live):
        reasons = portcfg.no_link(self.uplink, {r["port_idx"] for r in self.rows if r["up"]}, "TPLINK_UPLINK")
        reasons += portcfg.protected(want, live, {self.uplink}, "TPLINK_UPLINK")
        reasons += portcfg.protected(want, live, self.protect - {self.uplink}, "TPLINK_PROTECT")
        if self.pending.exists():
            reasons.append("pending transaction requires manual recovery")
        if set(want.ports) != set(PORTS):
            return reasons + ["need all 24 ports"]
        if live.vlans - {1} - set(tplink.target(want)):
            reasons.append("cannot remove the last member of an existing VLAN")
        if self._cfg is not None:
            # parse() fills missing ports with defaults. Never push a partial provisioning message.
            declared = {
                int(i)
                for i in re.findall(r"(?m)^switch\.port\.([0-9]{1,2})\.opmode=(?:switch|mirror)\r?$", self._cfg)
            }
            if not set(PORTS) <= declared:
                reasons.append("incomplete or unsupported port modes")
        mirrors = []
        for i, p in want.ports.items():
            if p.speed not in SPEEDS:
                reasons.append(f"port {i}: unsupported speed or duplex")
            if not 0 <= p.egress <= 1000000:
                reasons.append(f"port {i}: egress limit outside 0..1000000 kbit/s")
            if p.native not in live.vlans or not p.tagged <= live.vlans - {1, p.native}:
                reasons.append(f"port {i}: invalid native or tagged VLAN")
            if p.mirror is not None:
                mirrors.append(i)
                if p.mirror not in PORTS or p.mirror == i or not p.enabled or not want.ports[p.mirror].enabled:
                    reasons.append(f"port {i}: invalid mirror endpoints")
                if p.mirror != live.ports[i].mirror and self.rows[i - 1]["up"]:
                    reasons.append(f"port {i}: mirror destination has a link")
        if len(mirrors) > 1:
            reasons.append("only one mirror session is supported")
        if any(p.mirror != live.ports[i].mirror for i, p in want.ports.items()):
            for cfg in (live, want):
                if any(p.mirror in (set(self.protect) | {self.uplink}) for p in cfg.ports.values()):
                    reasons.append("protected mirror source")
        return reasons

    def unsettled(self):
        return self.pending.exists()

    def problem(self):
        return "review pending TP-Link transaction" if self.unsettled() else super().problem()

    def push(self, want, live):
        require(self.apply_enabled and self.web.writable, "writes disabled")
        reasons = self.refused(want, live)
        if reasons:
            log.warning("translator: NOT SENT: %s", "; ".join(reasons))
            return False
        old = self.raw
        new = target(old, want)
        changed = {i for i in PORTS if want.ports[i] != live.ports[i]}
        if old["mirror"] != new["mirror"]:
            changed |= mirror_ports(old["mirror"]) | mirror_ports(new["mirror"])
        changed -= set(self.protect) | {self.uplink}
        try:
            require(config(old) == live and config(new) == want, "cannot represent requested settings")
            guard(old, new, changed)
            with self.web.visit() as get:
                require(identity(get) == old["mac"], "switch identity changed")
                backup = self.web.change("/Config.cfg?btnBackup=Backup+Config").encode("latin-1")
                require(len(backup) == 4664 and b"<html" not in backup.lower(), "invalid backup")
                path = self.root / f"{time.time_ns()}.cfg"
                save(path, backup)
                require(path.read_bytes() == backup, "backup mismatch")
                rows, actual = snapshot(get)
                require(actual == old and rows[self.uplink - 1]["up"], "configuration changed or uplink down")
                dest = new["mirror"]["dest"]
                if dest and new["mirror"] != old["mirror"]:
                    require(not rows[dest - 1]["up"], "mirror destination now in use")
                save(self.pending, {"backup": path.name, "ports": sorted(changed)})
                saving = False
                try:
                    send(self.web, get, old, new, changed, self.uplink)
                    saving = True
                    persist(self.web)
                    rows, actual = snapshot(get)
                    require(actual == new and rows[self.uplink - 1]["up"], "post-save mismatch")
                except polled.ERRORS as exc:
                    log.warning("write failed (%s), attempting rollback", exc)
                    _, current = snapshot(get)
                    send(self.web, get, current, old, changed, self.uplink)
                    if saving:
                        persist(self.web)
                        rows, actual = snapshot(get)
                        require(actual == old and rows[self.uplink - 1]["up"], "rollback not confirmed")
                    self.pending.unlink()
                    return False
                self.pending.unlink()
                return True
        except polled.ERRORS as exc:
            log.warning("TP-Link change stopped: %s", exc)
            return None if self.pending.exists() else False
