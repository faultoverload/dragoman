"""The controller's gateway config -> the shape the translator takes.

The controller sends a gateway's configuration as `system_cfg`. For a gateway presented as a **UXG**
(UniFi Gateway Lite), which is the model this agent claims (docs/edgeos.md, "Which UniFi model to
present"), that text is **a JSON document**:

    {"udapi": { ... }, "ubntconf": "..."}

The `udapi` object holds the configuration in the UniFi OS "udapi" shape, and the sections of it are
the ones the agent understands:

  * `interfaces[]` — the interfaces and the bridges. A bridge is a network: `identification.id` is
    `br0`, `br20` and so on, `addresses[]` carries the addresses, and `bridge.id` is the VLAN id the
    bridge serves (0 for the untagged LAN).
  * `vlans[]` — the VLANs themselves, when the controller sends them.
  * `services.dhcpServers[]` — the DHCP pools: `gatewayAddress`, `ipv4Netmask`, `rangeStart`,
    `rangeStop`, `leaseTime`, `dnsServers`, `domain` and the `staticLeases[]`.
  * `services.dnsForwarder` — the resolver: the `listenInterfaces[]` it listens on and the
    `hostRecords[]`.
  * `firewall/filter[]` — the rule sets: `config.name` (the set's name) and `rules[]`.
  * `firewall/nat[]` — the NAT rules: `chain` (PREROUTING or POSTROUTING), `target` (DNAT or
    MASQUERADE) and the `translation`.
  * `routes/static[]` — the static routes.

**What this module is for.** The translator (agent/edgeos_translate.py) is a pure function over a
config dict. This module is the adapter that produces that dict from what the controller actually
sends. It is deliberately small and it is deliberately strict: a section it does not understand is
left out and **named in the report**, never guessed at.

**The one thing that is not guessed.** The EdgeRouter's own interface names are not the UniFi OS
ones. A UXG numbers its ports the other way round: its `eth0` is the LAN and its `eth1` is the WAN,
while the EdgeRouter's `eth0` is the WAN and its `eth1` its LAN (docs/edgeos.md). So the
adapter maps the controller's interface names onto the router's: the WAN interface is the one the
controller calls the WAN, and the LAN interface is the one the bridge sits on. A network's VLAN
interface on the EdgeRouter is the LAN interface with the VLAN id as a suffix (`eth1.20`), which is
the form the router's own configuration uses (the capture of 2026-12-24: `interfaces ethernet eth1
vif 20`).

**What is not here.** The `ubntconf` half of the document (the classic USG tree) is not read: the
agent claims the UXG model, and the controller sends the udapi document to a UXG. A `system_cfg`
that is not a udapi document is refused with the reason, not half-parsed.

**PROVEN-IN-LAB**: the parsing of a captured udapi document (the shape above, from the prior art's
own parser and from a `udapi-net-cfg.json` captured off a UniFi OS gateway). **UNPROVEN-ON-HARDWARE**:
that the controller this agent talks to sends exactly this shape, and that every key here is spelled
as the controller spells it. No controller has sent this agent a config: the agent has never been
adopted by a controller.
"""

import ipaddress
import json
import re

# The sections of the udapi document the agent reads.
SECTION_INTERFACES = "interfaces"
SECTION_VLANS = "vlans"
SECTION_DHCP = "services.dhcpServers"
SECTION_DNS = "services.dnsForwarder"
SECTION_FILTER = "firewall/filter"
SECTION_NAT = "firewall/nat"
SECTION_ROUTES = "routes/static"

# The rule sets of the firewall that EdgeOS has. The controller's own rule sets are named for its
# own chains; the two EdgeOS has are WAN_IN and WAN_LOCAL (the capture of 2026-12-24).
WAN_IN = "WAN_IN"
WAN_LOCAL = "WAN_LOCAL"

# The udapi NAT chains: PREROUTING is the port forwarding, POSTROUTING is the masquerade.
CHAIN_PRE = "PREROUTING"
CHAIN_POST = "POSTROUTING"

# The controller's firewall targets -> the EdgeOS actions. The lookup is case-insensitive: the
# controller writes ACCEPT and DROP, and the EdgeOS actions are accept and drop.
TARGETS = {"accept": "accept", "return": "accept", "drop": "drop", "reject": "reject"}

# The keys of a firewall rule and of a NAT rule the translator writes. Any other key that says something (a
# non-empty value) is a condition the agent cannot express, and a rule with one is refused: writing it without
# the condition would make it match more than the controller's rule does.
FILTER_SUPPORTED = {"id", "description", "target", "protocol", "ipVersion", "connectionState", "source",
                    "destination", "enabled"}
NAT_SUPPORTED = {"id", "description", "chain", "target", "protocol", "ipVersion", "enabled", "log", "destination",
                 "translation", "inInterface"}


def _empty(value):
    """Whether a rule's value says nothing: false, none, an empty string, list or object, or all of these inside.

    A number is never nothing: `dscp: 0` and `icmpType: 0` (an echo reply) are conditions, and a rule written without
    them matches more than the controller's rule does.
    """
    if value is None or value is False or value == "":
        return True
    if isinstance(value, (list, tuple)):
        return all(_empty(v) for v in value)
    if isinstance(value, dict):
        return all(_empty(v) for v in value.values())
    return False


# The controller's own chains (the jumps to the rule sets), and the rules it makes itself in every rule set.
SYSTEM_CHAINS = {"INPUT", "FORWARD", "OUTPUT", "FORWARD_IN", "FORWARD_OUT"}
DEFAULT_RULE = re.compile(r"^\[[A-Za-z0-9_]+\](Allow|Block|reject)\b", re.I)


def _operator_rule(ruleset, rule):
    """Whether a rule in a rule set the agent does not write is one an operator could have made.

    Not the controller's chains, not the rules with no description at the end of a set (the defaults, with the
    highest ids), not the ones it names itself (`[LAN_IN]Allow Network 192.0.2.0/24 Traffic`, `[WAN_OUT]reject ...`),
    and not IPv6-only rules, which the agent does not write in any rule set.
    """
    if ruleset in SYSTEM_CHAINS or rule.get("enabled") is False:
        return False
    description = str(rule.get("description") or "")
    if not description or DEFAULT_RULE.match(description):
        return False
    return str(rule.get("ipVersion") or "").lower() != "v6only"


def _unsupported(rule, supported, nested=None):
    """The keys of a rule that carry a condition the agent does not write, as `key` or `key.subkey`."""
    out = []
    for key, value in rule.items():
        if key in ("negateInInterface", "negateOutInterface") and _empty(value):
            continue
        if key not in supported:
            if not _empty(value):
                out.append(key)
            continue
        if key in (nested or {}) and isinstance(value, dict):
            out.extend(f"{key}.{sub}" for sub, inner in value.items() if sub not in nested[key] and not _empty(inner))
    return sorted(out)


class NotAConfig(Exception):
    """The text the controller sent is not a configuration the agent can read."""


def _udapi_of(system_cfg):
    """The udapi document out of the `system_cfg` text.

    The text is a JSON document with a `udapi` key. The `udapi` value is itself sometimes a JSON
    string (the controller sends it that way), so it is parsed again when it is a string.
    """
    if isinstance(system_cfg, (bytes, bytearray)):
        system_cfg = system_cfg.decode("utf-8", "replace")
    if isinstance(system_cfg, str):
        text = system_cfg.strip()
        if not text:
            raise NotAConfig("the controller sent an empty configuration")
        try:
            system_cfg = json.loads(text)
        except ValueError as exc:
            raise NotAConfig(f"the controller's configuration is not a JSON document: {exc}") from None
    if not isinstance(system_cfg, dict):
        raise NotAConfig("the controller's configuration is not a JSON object")
    if "udapi" not in system_cfg:
        raise NotAConfig("the controller's configuration has no 'udapi' document: this agent claims the "
                         "UniFi OS gateway model (UXG), and the classic USG configuration tree is not read")
    data = system_cfg["udapi"]
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError as exc:
            raise NotAConfig(f"the controller's udapi document is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise NotAConfig("the controller's udapi document is not a JSON object")
    return data


def _section(data, name):
    """A section of the udapi document, as a list (empty when it is not there).

    The name is a path: `services.dhcpServers` is the `dhcpServers` list inside the `services`
    object, and `firewall/filter` is a key of its own. A path that is not there is an empty list,
    never a guess.
    """
    value = data
    for step in str(name).split("."):
        if not isinstance(value, dict):
            return []
        value = value.get(step)
    if value is None:
        return []
    if isinstance(value, list):
        return [entry for entry in value if isinstance(entry, dict)]
    return []


def _v4_cidr(address):
    """The IPv4 address of an interface's address entry, with its prefix, or None."""
    if not isinstance(address, dict):
        return None
    if address.get("version") not in (None, "v4"):
        return None
    cidr = address.get("cidr")
    if not cidr or "/" not in str(cidr):
        return None
    try:
        return str(ipaddress.ip_interface(str(cidr)))
    except ValueError:
        return None


def _vlan_of_bridge(interface):
    """The VLAN id a bridge serves.

    The bridge's own `bridge.id` is the VLAN id (`0` for the untagged LAN). When the bridge is not
    there, the id in the interface's own name says it: `br20` is VLAN 20.
    """
    bridge = interface.get("bridge")
    if isinstance(bridge, dict) and bridge.get("id") is not None:
        try:
            return int(bridge["id"])
        except (TypeError, ValueError):
            pass
    name = str((interface.get("identification") or {}).get("id") or "")
    if name.startswith("br") and name[2:].isdigit():
        return int(name[2:])
    return None


def _is_wan(interface, members):
    """Whether an interface is the controller's WAN.

    The WAN is the interface the controller calls the WAN. Two things say so: the interface is
    outside every bridge (a bridge is a LAN), and the controller's comment on it starts with "WAN"
    (the capture of a UniFi OS gateway has "WAN" as the comment of `eth0`).
    """
    name = str((interface.get("identification") or {}).get("id") or "")
    if name in members:
        return False
    comment = str((interface.get("status") or {}).get("comment") or "")
    if comment.upper().startswith("WAN"):
        return True
    # An interface with a dynamic address and no bridge is the WAN as well (a DHCP client).
    for address in interface.get("addresses") or []:
        if isinstance(address, dict) and address.get("origin") == "dhcp":
            return True
    return False


def _mac(value):
    """A MAC address in the lower-case colon form, or None."""
    text = str(value or "").strip().lower()
    parts = text.split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    try:
        int("".join(parts), 16)
    except ValueError:
        return None
    return ":".join(parts)


def _int(value):
    """A whole number, or None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _bridge_interfaces(data):
    """{bridge id: [member interface ids]} from the udapi document."""
    out = {}
    for interface in _section(data, SECTION_INTERFACES):
        bridge = interface.get("bridge")
        if not isinstance(bridge, dict):
            continue
        name = str((interface.get("identification") or {}).get("id") or "")
        members = [str((member or {}).get("id") or "") for member in (bridge.get("interfaces") or [])]
        out[name] = [member for member in members if member]
    return out


def parse(system_cfg):
    """The controller's gateway config -> the dict the translator takes.

    The result is the shape at the top of agent/edgeos_translate.py: `networks`, `dns`, `wan`,
    `port_forwards`, `routes`, `nat` and `firewall`.

    The result also carries `unknown`: the sections of the udapi document the agent did not read.
    The push's report names them, so a configuration the agent only partly understood is visible
    rather than silent.
    """
    data = _udapi_of(system_cfg)
    bridges = _bridge_interfaces(data)
    members = {member for name, group in bridges.items() for member in group}

    # --- the interfaces and the networks --------------------------------------------------
    # The EdgeRouter's own names: its WAN is eth0 and its LAN is eth1 (docs/edgeos.md).
    # The controller's names are the UniFi OS ones, where the WAN is eth1 and the LAN eth0, so
    # the interface the controller calls the WAN is mapped onto the router's WAN and the rest onto
    # the router's LAN. A VLAN interface on the EdgeRouter is the LAN interface with the VLAN id
    # as a suffix: `eth1.20`.
    networks = []
    wan = None
    wan_names = []
    lan_interface = None
    for interface in _section(data, SECTION_INTERFACES):
        identification = interface.get("identification") or {}
        name = str(identification.get("id") or "")
        kind = str(identification.get("type") or "")
        if kind == "ethernet" and name in members:
            # A member of a bridge: the bridge is the network, this interface is a port.
            continue
        if _is_wan(interface, members):
            # The router has one WAN (`eth0`), so only the first WAN the controller lists is the one this config is
            # written for; a second (a failover WAN, `eth4` in the capture) is named, and what is on it is not written.
            wan_names.append(name)
            if wan is None:
                wan = {"mode": "dhcp", "interface": name}
            continue
        if kind != "bridge":
            continue
        vlan = _vlan_of_bridge(interface)
        address = None
        for entry in interface.get("addresses") or []:
            address = _v4_cidr(entry)
            if address:
                break
        if not address:
            continue
        network = {
            "name": str((interface.get("status") or {}).get("comment") or name),
            "vlan": vlan,
            "ip_subnet": address,
            # The interface the VLAN interface sits on: the router's LAN. The untagged bridge is
            # the management network, and the agent does not write it.
            "interface": None,
            "dhcpd_enabled": False,
        }
        if vlan is None:
            # A bridge with no VLAN id of its own: the management network. It is not written by
            # the agent.
            network["vlan"] = None
        networks.append(network)

    # --- the DHCP pools ------------------------------------------------------------------
    for server in _section(data, SECTION_DHCP):
        if server.get("enabled") is False:
            continue
        if server.get("ipVersion") not in (None, "v4"):
            continue
        gateway = server.get("gatewayAddress")
        prefix = _int(server.get("ipv4Netmask"))
        if not gateway or prefix is None:
            continue
        try:
            network = ipaddress.ip_network(f"{gateway}/{prefix}", strict=False)
        except ValueError:
            continue
        # The scope belongs to the network whose subnet it is.
        target = None
        for entry in networks:
            try:
                if ipaddress.ip_interface(entry["ip_subnet"]).network == network:
                    target = entry
                    break
            except ValueError:
                continue
        if target is None:
            continue
        target["dhcpd_enabled"] = True
        target["dhcpd_gateway"] = str(gateway)
        target["dhcpd_start"] = server.get("rangeStart")
        target["dhcpd_stop"] = server.get("rangeStop")
        target["dhcpd_leasetime"] = _int(server.get("leaseTime"))
        servers = server.get("dnsServers")
        if isinstance(servers, list) and servers:
            target["dhcpd_dns_1"] = servers[0]
        domain = server.get("domain")
        if domain:
            target["dhcpd_domain_name"] = domain
        mappings = []
        for lease in server.get("staticLeases") or []:
            if not isinstance(lease, dict):
                continue
            mac = _mac(lease.get("id"))
            addresses = lease.get("addresses")
            if not mac or not isinstance(addresses, list) or not addresses:
                continue
            # The controller hard-codes one lease: the default address of an unconfigured device.
            if mac == "00:00:00:00:00:00":
                continue
            mappings.append({"mac": mac, "ip": addresses[0]})
        if mappings:
            target["dhcpd_static_mappings"] = mappings

    # --- the DNS forwarder ----------------------------------------------------------------
    forwarder = data.get("services", {})
    forwarder = forwarder.get("dnsForwarder") if isinstance(forwarder, dict) else None
    listen_on = []
    if isinstance(forwarder, dict):
        for entry in forwarder.get("listenInterfaces") or []:
            name = str((entry or {}).get("id") or "")
            if name:
                listen_on.append(name)

    # --- the NAT rules ---------------------------------------------------------------------
    port_forwards = []
    skipped = []
    primary_wan = (wan or {}).get("interface")
    other_wans = [name for name in wan_names if name != primary_wan]
    nat = {"masquerade": False, "interface": None}
    for rule in _section(data, SECTION_NAT):
        if rule.get("enabled") is False:
            continue
        target = str(rule.get("target") or "").upper()
        chain = str(rule.get("chain") or "").upper()
        if target == "MASQUERADE" and chain == CHAIN_POST:
            out_interface = str((rule.get("outInterface") or {}).get("id") or "") or None
            if out_interface in other_wans:
                skipped.append({"feature": "nat", "name": rule.get("description") or f"nat rule {rule.get('id')}",
                                "reason": f"a masquerade on {out_interface}, a second WAN: the router has one WAN "
                                          f"({primary_wan}), and the agent writes the masquerade for that one"})
                continue
            nat["masquerade"] = True
            nat["interface"] = out_interface
            continue
        if target == "DNAT" and chain == CHAIN_PRE:
            translation = rule.get("translation") or {}
            address = translation.get("address")
            port = translation.get("port")
            destination = rule.get("destination") or {}
            original = destination.get("port")
            in_interface = str((rule.get("inInterface") or {}).get("id") or "")
            name = rule.get("description") or f"port {original}"
            if not address or not original:
                skipped.append({"feature": "port_forwards", "name": name,
                                "reason": "a destination NAT rule with no translated address or no port"})
                continue
            if in_interface in other_wans:
                # The router has one WAN. A forward written for it would open the port on the first WAN, which is
                # not the interface the controller's rule is on.
                skipped.append({"feature": "port_forwards", "name": name,
                                "reason": f"a destination NAT rule on {in_interface}, a second WAN: the router has one "
                                          f"WAN ({primary_wan}), and the forward would open the port there instead"})
                continue
            if in_interface != primary_wan:
                # A DNAT rule on a LAN interface (or on none) redirects the LAN's own traffic. It is not a
                # forward from the WAN, and writing it as one would open the router to the internet.
                skipped.append({"feature": "port_forwards", "name": name,
                                "reason": f"a destination NAT rule on {in_interface or 'every interface'}, not on a "
                                          f"WAN interface: a redirect of the LAN's own traffic, which is not "
                                          f"written as a port forward"})
                continue
            port_forwards.append({
                "id": rule.get("id"),
                "name": name,
                "forwarding_ip": address,
                "forwarding_port": original,
                "forwarding_port_to": port or original,
                "protocol": str(rule.get("protocol") or "tcp_udp"),
                "forwarding_networks": in_interface,
                "unsupported": _unsupported(rule, NAT_SUPPORTED, {"destination": {"port"}, "translation": {"address", "port"},
                                                                  "inInterface": {"id"}}),
            })
        elif target not in ("MASQUERADE", "DNAT") or chain not in (CHAIN_PRE, CHAIN_POST):
            skipped.append({"feature": "nat", "name": rule.get("description") or f"nat rule {rule.get('id')}",
                            "reason": f"a {target or 'no-target'} rule on the {chain or 'no'} chain, which the agent "
                                      f"does not write"})

    # --- the static routes -----------------------------------------------------------------
    routes = []
    for route in _section(data, SECTION_ROUTES):
        if route.get("enabled") is False:
            continue
        destination = route.get("destination") or route.get("prefix")
        if not destination:
            continue
        entry = {"static-route_network": destination}
        next_hop = route.get("nextHop") or route.get("nexthop") or route.get("gateway")
        if next_hop:
            entry["static-route_nexthop"] = next_hop
        interface = route.get("interface") or route.get("outInterface")
        if isinstance(interface, dict):
            interface = interface.get("id")
        if interface:
            entry["static-route_interface"] = interface
        distance = _int(route.get("distance"))
        if distance is not None:
            entry["static-route_distance"] = distance
        routes.append(entry)

    # --- the firewall rule sets -------------------------------------------------------------
    firewall = []
    for ruleset in _section(data, SECTION_FILTER):
        config = ruleset.get("config") or {}
        name = str(config.get("name") or "")
        if name not in (WAN_IN, WAN_LOCAL):
            # A rule set EdgeOS has no counterpart for is not translated, and the report says so: the rules an
            # operator made in it (a LAN_IN rule that drops one network's traffic) are listed as skipped, so a policy
            # that is not on the router is never a silent one. The controller's own chains and its default rules are
            # left out of the list: they are the same on every gateway.
            for rule in ruleset.get("rules") or []:
                if isinstance(rule, dict) and _operator_rule(name, rule):
                    skipped.append({"feature": "firewall", "name": rule.get("description") or f"rule {rule.get('id')}",
                                    "reason": f"a rule in {name or 'a rule set with no name'}: the agent writes "
                                              f"{WAN_IN} and {WAN_LOCAL} only, so this rule is not on the router"})
            continue
        for rule in ruleset.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            if rule.get("enabled") is False:
                continue
            target = str(rule.get("target") or "")
            action = TARGETS.get(target.lower())
            unsupported = _unsupported(rule, FILTER_SUPPORTED, {"source": {"address", "port"},
                                                                "destination": {"address", "port"}})
            if action is None:
                unsupported.append(f"target {target or '(none)'}")
            version = str(rule.get("ipVersion") or "both").lower()
            if version == "v6only":
                # EdgeOS keeps IPv6 rules in `ipv6-name` sets, which the agent does not write: the rule is
                # reported, not written, and the router's own IPv6 rules are left as they are.
                skipped.append({"feature": "firewall", "name": rule.get("description") or f"rule {rule.get('id')}",
                                "reason": "an IPv6-only rule: the agent writes IPv4 rule sets only"})
                continue
            entry = {
                "id": rule.get("id"),
                "name": rule.get("description") or f"rule {rule.get('id')}",
                "action": action,
                "ruleset": name,
                "protocol": str(rule.get("protocol") or "all"),
                "index": _int(rule.get("id")) or 0,
                "states": [str(s).lower() for s in rule.get("connectionState") or []],
                "ip_version": version,
                "unsupported": unsupported,
            }
            source = rule.get("source") or {}
            if source.get("address"):
                entry["source"] = source["address"]
            if source.get("port"):
                entry["source_port"] = str(source["port"])
            destination = rule.get("destination") or {}
            if destination.get("address"):
                entry["destination"] = destination["address"]
            if destination.get("port"):
                entry["destination_port"] = str(destination["port"])
            firewall.append(entry)

    # The sections the agent did not read. They are named, never ignored silently.
    known = {SECTION_INTERFACES, SECTION_VLANS, SECTION_FILTER, SECTION_NAT, SECTION_ROUTES}
    services = data.get("services")
    if isinstance(services, dict):
        known |= {f"services.{name}" for name in services}
    unknown = sorted(name for name in data if name not in known and not name.startswith("version")
                     and name not in ("system", "unifi"))

    return {
        "networks": networks,
        "dns": {"listen_on": listen_on},
        "wan": wan or {"mode": "dhcp"},
        "port_forwards": port_forwards,
        "routes": routes,
        "nat": nat,
        "firewall": firewall,
        "skipped": skipped,
        # Which sections the controller's config had: a section it did not have says nothing about what is wanted,
        # so the agent deletes nothing from it.
        "present": {name: isinstance(data.get(section), list) for name, section in
                    (("firewall", SECTION_FILTER), ("nat", SECTION_NAT), ("routes", SECTION_ROUTES))},
        "wans": wan_names,
        "unknown": unknown,
        # The names the controller used, so the caller can map them onto the router's own.
        "controller_wan": (wan or {}).get("interface"),
    }


# --- the controller's names and the router's names ---------------------------------------------------------

# The EdgeRouter's own interfaces: eth0 is the WAN and eth1 is the LAN (docs/edgeos.md, and
# the capture of 2026-12-24). The controller's names are the UniFi OS ones, where eth0 is the LAN
# and eth1 the WAN, so a name that is copied across unchanged would put the VLAN interfaces on the
# router's WAN.
ROUTER_WAN = "eth0"
ROUTER_LAN = "eth1"


def map_interfaces(config, router_wan=None, router_lan=None):
    """The controller's interface names -> the router's own.

    The WAN the controller named becomes the router's WAN, and everything else (the bridges, and
    the LAN the VLAN interfaces sit on) becomes the router's LAN. The router's own names are taken
    from its configuration when the caller has them, so the mapping follows the device rather than
    a constant.

    The name of the VLAN interface on the router is the LAN interface with the VLAN id as a suffix:
    `eth1.20`. That is the form the router's own configuration uses (the capture of 2026-12-24:
    `interfaces ethernet eth1 vif 20`).
    """
    wan = router_wan or ROUTER_WAN
    lan = router_lan or ROUTER_LAN
    # The controller's WAN interface is the router's WAN: the controller's names are the UniFi OS
    # ones (eth1 is the WAN there), the router's are the EdgeOS ones (eth0 is the WAN here).
    config.setdefault("wan", {})["interface"] = wan
    for network in config.get("networks") or []:
        network["interface"] = lan
    # The DNS forwarder's listen-on interfaces are the controller's bridges: on the router they are
    # the VLAN interfaces, and the untagged one is the LAN itself.
    listen_on = []
    for name in (config.get("dns") or {}).get("listen_on") or []:
        listen_on.append(_router_name(name, config, lan))
    config.setdefault("dns", {})["listen_on"] = listen_on
    # The NAT's outbound interface is the controller's WAN: on the router it is the router's WAN.
    if config.get("nat", {}).get("masquerade"):
        config["nat"]["interface"] = wan
    # The port forwards' incoming interface is the controller's WAN: on the router it is the WAN.
    for forward in config.get("port_forwards") or []:
        if forward.get("forwarding_networks"):
            forward["forwarding_networks"] = wan
    return config


def _router_name(name, config, lan):
    """The controller's interface name -> the router's own name.

    A bridge (`br20`) is a network: on the router it is the VLAN interface on the LAN. The untagged
    bridge (`br0`) is the LAN itself.
    """
    if name == lan:
        return name
    for network in config.get("networks") or []:
        vlan = network.get("vlan")
        if vlan is None:
            continue
        if name in (f"br{vlan}", f"vlan{vlan}"):
            # The untagged bridge (VLAN 0) is the LAN itself; a tagged one is the VLAN interface
            # on it.
            return lan if int(vlan) == 0 else f"{lan}.{vlan}"
    return name
