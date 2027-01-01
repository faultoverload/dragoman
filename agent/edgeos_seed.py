"""The EdgeRouter's own configuration, read into the controller's view, without changing anything.

This is the "adopt read-only" path of docs/seed.md for the EdgeRouter: the router's running
configuration is imported into the controller's picture of the device, so the controller shows the
networks, the DHCP scopes, the DNS forwarders, the routes, the NAT rules and the firewall rulesets
that the router already runs.

Two rules hold everywhere in this module:

  * **Nothing is pushed.** This module reads a configuration text and returns plain data. There is
    no code path here that sends a command to the router, and the objects it returns carry
    `owned_by: "router"` and `imported: True`, so the controller's view says where they came from.
  * **Nothing is invented.** Every field comes from the configuration text that was parsed. A
    section the router does not have is absent from the result, not filled in with a default.

The parser is in edgeos_config.py; the drift detector is in edgeos_drift.py.
"""

import edgeos_config as cfg

# Every imported object says where it came from. The controller's view of the device must not make
# these look like settings the agent made, or a later push would try to write them back.
IMPORTED = {"imported": True, "owned_by": "router", "managed_by": "router"}


def _imported(**fields):
    """An imported object: the fields, plus the tag that says the router owns it."""
    return {**fields, **IMPORTED}


# --- the interfaces, the VLANs and the networks ---------------------------------------

def interfaces(tree):
    """The interfaces the configuration has, as plain data.

    Each entry: name (the interface's own name, "eth1"), type ("ethernet", "loopback", "openvpn"),
    description, the addresses it holds, whether it is disabled, its MTU, and the VLAN interfaces
    that sit on it (each with the same fields, plus `vlan`).

    The VLAN interfaces are `vif N { ... }` blocks under an interface: `vif 20` is VLAN 20 on eth1.
    """
    out = {}
    node = tree.child("interfaces")
    if node is None:
        return out
    for kind in ("ethernet", "loopback", "openvpn", "vif", "switch", "ethernet-switch", "bond", "bonding"):
        for entry in node.children_of(kind):
            if kind == "vif":
                continue       # a vif is read under the interface it sits on
            record = _interface(entry, kind)
            out[entry.name] = record
            for vif in entry.children_of("vif"):
                child = _interface(vif, "vif")
                child["vlan"] = _vlan_id(vif.name)
                child["parent"] = entry.name
                record.setdefault("vlans", []).append(child)
    return out


def _interface(node, kind):
    """One interface, from its node."""
    addresses = []
    for child in node.children:
        if child.kind != "leaf":
            continue
        if child.key == "address":
            addresses.append(child.value)
    return {
        "name": node.name,
        "type": kind,
        "description": node.value_of("description", "") or "",
        "addresses": addresses,
        "disabled": node.bool_of("disable", False),
        "mtu": node.int_of("mtu"),
        "duplex": node.value_of("duplex"),
        "speed": node.value_of("speed"),
        "vlans": [],
    }


def _vlan_id(name):
    """The VLAN id of a `vif N` name, or None when the name is not a number."""
    try:
        return int(name)
    except (TypeError, ValueError):
        return None


def networks(interfaces_):
    """The networks the router serves: one per interface with an address, one per VLAN.

    Each entry carries the address in CIDR, the VLAN id (None for an interface that is not a VLAN),
    the description, and the tag that says it was imported from the router.
    """
    out = []
    for name, record in sorted(interfaces_.items()):
        addresses = [a for a in record["addresses"] if a and "/" in a and ":" not in a]
        if addresses:
            out.append(_imported(
                name=name,
                vlan=record.get("vlan"),
                parent=record.get("parent"),
                description=record["description"] or name,
                addresses=list(addresses),
                disabled=record["disabled"],
                mtu=record["mtu"],
            ))
        for vif in record.get("vlans", []):
            vaddrs = [a for a in vif["addresses"] if a and "/" in a and ":" not in a]
            if not vaddrs:
                continue
            out.append(_imported(
                name=f"{record['name']}.{vif['vlan']}",
                vlan=vif["vlan"],
                parent=record["name"],
                description=vif["description"] or f"{record['name']}.{vif['vlan']}",
                addresses=list(vaddrs),
                disabled=vif["disabled"],
                mtu=vif["mtu"],
            ))
    return out


# --- the WAN ---------------------------------------------------------------------------

def wan(tree, interfaces_):
    """The WAN interface: how it gets its address, and what it is.

    The EdgeRouter's WAN is `eth0` with `address dhcp`: the address comes from the ISP, so the
    controller's view of the WAN is "a DHCP client", with the interface's description.
    """
    node = tree.find(("interfaces", ("ethernet", "eth0")))
    if node is None:
        return None
    record = interfaces_.get("eth0") or _interface(node, "ethernet")
    addresses = [a for a in record["addresses"] if a and "/" in a]
    return _imported(
        interface="eth0",
        description=record["description"] or "WAN",
        mode="dhcp" if "dhcp" in record["addresses"] else "static",
        addresses=addresses,
        disabled=record["disabled"],
        # The gateway the WAN's default route points at. It comes from the routing table, not from
        # the configuration: EdgeOS learns it from the ISP.
        gateway=None,
    )


# --- the DHCP server ------------------------------------------------------------------

def dhcp(tree):
    """The DHCP scopes the router runs, and their static mappings.

    Each scope: the shared network's name, the subnet with its default router, its DNS servers,
    its domain name, the lease time, the address range (start and stop), and the static mappings
    (a name, an address and a MAC) that the router hands out by hand.
    """
    node = tree.find(("service", "dhcp-server"))
    if node is None:
        return []
    out = []
    for shared in node.children_of("shared-network-name"):
        for subnet in shared.children_of("subnet"):
            scope = {
                "pool": shared.name,
                "subnet": subnet.name,
                "default_router": subnet.value_of("default-router"),
                "dns_servers": [c.value for c in subnet.children_of("dns-server")],
                "domain_name": subnet.value_of("domain-name"),
                "lease": subnet.int_of("lease"),
                "unifi_controller": subnet.value_of("unifi-controller"),
                "range": None,
                "static_mappings": [],
            }
            start = subnet.block_of("start")
            if start is not None:
                scope["range"] = {"start": start.name, "stop": start.value_of("stop")}
            for mapping in subnet.children_of("static-mapping"):
                scope["static_mappings"].append({
                    "name": mapping.name,
                    "ip": mapping.value_of("ip-address"),
                    "mac": mapping.value_of("mac-address"),
                })
            out.append(_imported(**scope))
    return out


def dhcp_settings(tree):
    """The DHCP server's own settings: whether it is off, and whether it uses dnsmasq."""
    node = tree.find(("service", "dhcp-server"))
    if node is None:
        return {}
    return {
        "disabled": node.bool_of("disabled", False),
        "static_arp": node.bool_of("static-arp", False),
        "use_dnsmasq": node.bool_of("use-dnsmasq", False),
        "hostfile_update": node.bool_of("hostfile-update", False),
    }


# --- the DNS forwarders ---------------------------------------------------------------

def dns(tree):
    """The DNS forwarders: the interfaces the resolver listens on, and the cache size."""
    node = tree.find(("service", "dns", "forwarding"))
    if node is None:
        return None
    return _imported(
        listen_on=[c.value for c in node.children_of("listen-on")],
        cache_size=node.int_of("cache-size"),
    )


def name_servers(tree):
    """The name servers the router itself uses (`system name-server`).

    These are the router's own resolvers, not the ones it hands out with DHCP.
    """
    node = tree.child("system")
    if node is None:
        return []
    return [c.value for c in node.children_of("name-server")]


# --- the static routes ----------------------------------------------------------------

def static_routes(tree):
    """The static routes the configuration holds (`protocols static`).

    EdgeOS writes them as `route <network> { next-hop <address> { distance <n> } }` and, for a route that leaves by
    an interface, `interface-route <network> { next-hop-interface <interface> { distance <n> } }`. Each route this
    returns: the destination, the next hop or the interface, and the distance. A `blackhole` route is imported as
    one, with no next hop (a route that has hops and a blackhole is both).
    """
    node = tree.find(("protocols", "static"))
    if node is None:
        return []
    out = []
    for route in node.children_of("route"):
        hops = route.children_of("next-hop")
        for hop in hops:
            out.append(_imported(
                destination=route.name,
                next_hop=hop.name or hop.value,
                interface=None,
                distance=hop.int_of("distance"),
                blackhole=False,
            ))
        blackhole = route.child("blackhole")
        if blackhole is not None or not hops:          # a route can have a blackhole beside its hops
            out.append(_imported(
                destination=route.name,
                next_hop=None,
                interface=None,
                distance=blackhole.int_of("distance") if blackhole is not None else None,
                blackhole=blackhole is not None,
            ))
    for route in node.children_of("interface-route"):
        for hop in route.children_of("next-hop-interface"):
            out.append(_imported(
                destination=route.name,
                next_hop=None,
                interface=hop.name or hop.value,
                distance=hop.int_of("distance"),
                blackhole=False,
            ))
    return out


# --- the NAT and the port forwards ---------------------------------------------------

def nat(tree):
    """The NAT rules (`service nat rule N { ... }`).

    Each rule: its number, what it does (masquerade, source, destination), the interface it
    applies to, and the addresses and ports it carries.
    """
    node = tree.find(("service", "nat"))
    if node is None:
        return []
    out = []
    for rule in node.children_of("rule"):
        out.append(_imported(
            number=rule.name,
            type=rule.value_of("type"),
            description=rule.value_of("description", "") or "",
            outbound_interface=rule.value_of("outbound-interface"),
            inbound_interface=rule.value_of("inbound-interface"),
            source_address=rule.value_of("source-address"),
            destination_address=rule.value_of("destination-address"),
            source_port=rule.value_of("source-port"),
            destination_port=rule.value_of("destination-port"),
            log=rule.bool_of("log", False),
        ))
    return out


def port_forwards(tree):
    """The port-forwarding rules (`port-forward rule N { ... }`).

    Each rule: its number, its description, the protocol, the port on the WAN, and the address and
    port it forwards to.
    """
    node = tree.child("port-forward")
    if node is None:
        return []
    out = []
    for rule in node.children_of("rule"):
        forward = rule.child("forward-to")
        out.append(_imported(
            number=rule.name,
            description=rule.value_of("description", "") or "",
            protocol=rule.value_of("protocol"),
            original_port=rule.value_of("original-port"),
            original_port_name=rule.value_of("original-port-name"),
            address=forward.value_of("address") if forward is not None else None,
            port=forward.value_of("port") if forward is not None else None,
            disable=rule.bool_of("disable", False),
        ))
    return _imported(
        rules=out,
        wan_interface=node.value_of("wan-interface"),
        lan_interfaces=[c.value for c in node.children_of("lan-interface")],
        hairpin_nat=node.bool_of("hairpin-nat", False),
        auto_firewall=node.bool_of("auto-firewall", False),
    )


# --- the firewall ----------------------------------------------------------------------

def _side(node):
    """The `source` or `destination` of a firewall rule: its address and its port, as text, or None for each."""
    if node is None:
        return {"address": None, "port": None}
    return {"address": node.value_of("address"), "port": node.value_of("port")}


def firewall(tree):
    """The firewall rulesets, as read-only information.

    The controller has no way to own an EdgeOS ruleset, so these are imported as information
    only: what the rulesets are, what their default action is, and what each rule does. Nothing
    here is ever written back to the router.

    Each ruleset: its name, its description, its default action, and its rules (a number, an
    action, a description, the protocol, and the states it matches).
    """
    node = tree.child("firewall")
    if node is None:
        return None
    rulesets = []
    for ruleset in node.children_of("name"):
        rules = []
        for rule in ruleset.children_of("rule"):
            state = rule.child("state")
            rules.append({
                "number": rule.name,
                "action": rule.value_of("action"),
                "description": rule.value_of("description", "") or "",
                "protocol": rule.value_of("protocol"),
                "log": rule.bool_of("log", False),
                "states": {s.key: bool(s.value in (None, "enable")) for s in (state.children if state else [])},
                "source": _side(rule.child("source")),
                "destination": _side(rule.child("destination")),
            })
        rulesets.append({
            "name": ruleset.name,
            "description": ruleset.value_of("description", "") or "",
            "default_action": ruleset.value_of("default-action"),
            "enable_default_log": ruleset.bool_of("enable-default-log", False),
            "rules": rules,
        })
    groups = []
    for group in node.children_of("group"):
        for entry in group.children:
            groups.append({
                "group": entry.name,
                "description": entry.value_of("description", "") or "",
                "networks": [c.value for c in entry.children_of("network")],
            })
    return _imported(
        rulesets=rulesets,
        groups=groups,
        global_settings={c.key: (c.value if c.value is not None else True)
                         for c in node.children if c.kind == "leaf"},
    )


# --- the whole seed ---------------------------------------------------------------------

def seed(text):
    """The whole seed: everything the router runs, imported into the controller's view.

    `text` is the output of `show configuration`. The result is plain data, ready to be written
    into the controller's device record (or into a file for the operator to look at).

    The text is scrubbed before it is parsed: the router's passwords, its SNMP community and its
    users' SSH keys are replaced by a marker, so no secret reaches the seed or the controller.
    """
    tree = cfg.parse(cfg.scrub(text))
    interfaces_ = interfaces(tree)
    return {
        "source": "show configuration",
        "read_only": True,
        "pushed": False,
        "interfaces": {name: _imported(**record) for name, record in sorted(interfaces_.items())},
        "networks": networks(interfaces_),
        "wan": wan(tree, interfaces_),
        "dhcp": dhcp(tree),
        "dhcp_settings": dhcp_settings(tree),
        "dns": dns(tree),
        "name_servers": name_servers(tree),
        "static_routes": static_routes(tree),
        "nat": nat(tree),
        "port_forwards": port_forwards(tree),
        "firewall": firewall(tree),
        "system": _system(tree),
    }


def _system(tree):
    """The system settings that the controller's view of the device may show."""
    node = tree.child("system")
    if node is None:
        return {}
    mappings = []
    for mapping in node.children_of("static-host-mapping"):
        # `host-name dns-host { alias dns-host; inet 198.18.1.6 }`: the name is the block's own name.
        host = mapping.block_of("host-name")
        if host is None:
            continue
        mappings.append({"host_name": host.name, "alias": host.value_of("alias"),
                         "inet": host.value_of("inet")})
    ntp = node.child("ntp")
    return {
        "host_name": node.value_of("host-name"),
        "domain_name": node.value_of("domain-name"),
        "name_server": node.value_of("name-server"),
        "time_zone": node.value_of("time-zone"),
        "static_host_mappings": mappings,
        "ntp_servers": [c.name for c in ntp.children_of("server")] if ntp is not None else [],
    }