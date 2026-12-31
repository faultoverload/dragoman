"""The controller's gateway config -> the EdgeOS commands that would make the router do it.

This module is a pure translator: it takes the config and the router's own state and gives back the
EdgeOS command sets, the refusals and the diff. It never talks to the router and never decides whether
to send anything: the caller does that (agent/edgeos_apply.py), and it does it in a dry run until the
owner turns the apply flag on.

**The input.** The config is the controller's view of the gateway, in the field names of the UniFi
Network REST API, which is where the controller keeps it and from which it builds the push:

  * `networks`: a list of the networks (the controller's `rest/networkconf`): each with `name`, `vlan`,
    `ip_subnet`, `purpose` and the `dhcpd_*` settings.
  * `routes`: a list of the static routes (the controller's `rest/routing`): each with
    `static-route_network`, `static-route_nexthop`, `static-route_type` and `static-route_distance`.
  * `firewall`: the firewall policy as the controller's rule list: each with `name`, `action`, `index`,
    the rule set it belongs to (`WAN_IN` or `WAN_LOCAL`) and the protocols and addresses it matches.
  * `port_forwards`: the port forwarding rules: each with `name`, `forwarding_networks`,
    `forwarding_port`, `forwarding_ip` and `protocol`.
  * `nat`: the NAT settings: `masquerade` and the interface it applies to.
  * `dns`: the forwarders: `listen_on` and `upstream_servers`.
  * `wan`: the WAN's own settings: `mode` (dhcp or static) and the address.

The translator accepts this shape, and nothing else. A config it does not understand is a refusal, not
a guess.

**The rules.**

  * **Every feature is behind its own flag, and every flag is off by default** (agent/edgeos_flags.py).
    A feature that is off is not rendered and not claimed: the report says which features were off.
  * **Every change is checked against the lock-out guard** (agent/edgeos_guard.py) before it is
    rendered. A change that would touch the WAN's addressing, the management access, the management
    VLAN's DHCP scope or the default route is refused, and the refusal names the thing.
  * **Only the agent's own objects are written** (agent/edgeos_own.py): the rules from 5000 up with the
    `dragoman:` description tag. The router's own rules are never written and never deleted.
  * **What EdgeOS cannot express is refused with its reason** (agent/edgeos_flags.py): never a silent
    no-op.

The EdgeOS syntax used here was read out of this router's own configuration (the capture of 2026-12-24):
the `interfaces ethernet eth1 vif 20 { address 198.18.2.2/25 }` form for a VLAN, the
`service dhcp-server shared-network-name LAN { subnet 198.18.2.0/25 { ... } }` form for a scope, the
`port-forward rule 1 { description ... forward-to { address ... port ... } original-port ... protocol ... }`
form for a forward, the `service nat rule 5000 { type masquerade outbound-interface eth0 }` form for the
masquerade, and the `firewall name WAN_IN { rule 1 { action accept ... } }` form for a rule set. The form for a
static route, `protocols static route <network> next-hop <address>`, is EdgeOS's documented one: this router's
configuration has no static route to read it from.

Nothing here has been run against a real router: the syntax is checked against the parser in
agent/edgeos_config.py and against the captured configuration, and against a VyOS container where one
could be run (this machine has no Docker, so that check is not done here; see docs/edgeos-rollout.md).
"""

import ipaddress
import re
import shlex

import edgeos_flags as flags
import edgeos_guard as guard
import edgeos_own as own
import edgeos_plan as plan_

# The rule sets the controller's firewall policy is written into. EdgeOS has no zones: it has these two
# named rule sets, and the interface says which one applies to it.
WAN_IN = "WAN_IN"
WAN_LOCAL = "WAN_LOCAL"

# The controller's firewall actions -> the EdgeOS actions. The lookup is case-insensitive: the
# controller writes ALLOW and BLOCK, and a hand-written config may write accept.
ACTIONS = {name.lower(): action for name, action in {
    "ALLOW": "accept", "BLOCK": "drop", "REJECT": "reject", "accept": "accept", "drop": "drop",
    "reject": "reject"}.items()}

# The controller's protocols -> the EdgeOS protocols. `ALL` is `all` in EdgeOS.
PROTOCOLS = {name.lower(): protocol for name, protocol in {
    "ALL": "all", "TCP": "tcp", "UDP": "udp", "TCP_AND_UDP": "tcp_udp", "ICMP": "icmp",
    "all": "all", "tcp": "tcp", "udp": "udp", "tcp_udp": "tcp_udp", "icmp": "icmp"}.items()}

# The connection states a rule may name, and the EdgeOS `state` keywords for them.
STATES = ("established", "related", "invalid", "new")

# A port, a range or a list of them: `80`, `8000-8010`, `80,443`.
PORTS = re.compile(r"^\d{1,5}([-,]\d{1,5})*$")

# The controller's port-forward protocols -> the EdgeOS ones.
FORWARD_PROTOCOLS = {"tcp": "tcp", "udp": "udp", "tcp_udp": "tcp_udp", "tcp_and_udp": "tcp_udp"}

# The EdgeOS keyword for a boolean that is on: `enable`. A boolean that is off is left out of the
# command set (the router's own default then stands).
ON = "enable"


class Refused(Exception):
    """A change the agent will not make, with the reason."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Unsupported(Refused):
    """A feature EdgeOS cannot express. The reason says "unsupported by hardware/OS"."""


# --- the small helpers --------------------------------------------------------------------------------------

def _cidr(value, what):
    """An address with its prefix, or a refusal when it is not one.

    The host address is kept: the router's own address on a network is `198.18.2.2/25`, not the network's
    `198.18.2.0/25`. A plain network (a route's destination) is kept as the network it is.
    """
    text = str(value)
    try:
        if "/" in text:
            address, prefix = text.split("/", 1)
            return f"{ipaddress.ip_address(address)}/{int(prefix)}"
        return f"{ipaddress.ip_address(text)}/32"
    except ValueError:
        raise Refused(f"{what}: {value!r} is not an address or a network") from None


def _network(value, what):
    """A network in CIDR form, or a refusal when it is not one."""
    try:
        return str(ipaddress.ip_network(str(value), strict=False))
    except ValueError:
        raise Refused(f"{what}: {value!r} is not an address or a network") from None


def _address(value, what):
    """An address string, or a refusal when it is not one."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        raise Refused(f"{what}: {value!r} is not an address")


def _q(value):
    """A value of a `set` command, quoted for the shell the command script runs in.

    The names, descriptions and addresses in a command come from the controller (the name of a network, of a
    port forward, of a DHCP mapping), and the commands are lines of a shell script run as the router's configuration
    user. A value is therefore always quoted with `shlex.quote`, so a name like `Kid's LAN` is one word and a name
    that tries to end the line and start a command (`x'; reboot #`) is still only a name. `shlex.quote` leaves a safe
    word bare; this puts the single quotes round it anyway, as the commands have always been written.
    """
    quoted = shlex.quote(str(value))
    return quoted if quoted.startswith("'") else f"'{quoted}'"


def _t(value):
    """A word of a command that is not a value (an interface name, a rule set's name), quoted only when it must be."""
    return shlex.quote(str(value))


def _quote(text):
    """A value in the EdgeOS configuration's quoting, when it needs it.

    The router writes a value with a space or a quote in it as `"..."`. A value that is a single word
    without a quote is written bare. The parser in agent/edgeos_config.py reads both back.
    """
    text = "" if text is None else str(text)
    if text == "":
        return '""'
    if re.fullmatch(r"[^\s\"'\\]+", text):
        return text
    escaped = text.replace("\\", "\\\\").replace("\"", "\\\"")
    return f'"{escaped}"'


def _rule_number(index, kind="firewall_rule"):
    """The number the agent gives to the rule at position `index`."""
    return own.number_for(kind, index)


def _vif_name(interface, vlan):
    """The name of the VLAN interface: `eth1.20`."""
    return f"{interface}.{vlan}"


# --- the change model ---------------------------------------------------------------------------------------

class Change:
    """One change to the router's configuration.

    A change knows where it goes (its path in the router's configuration), what it sets (its fields),
    and what it means as EdgeOS commands. The commands are what the apply step sends; the path and the
    fields are what the guard, the ownership check and the diff look at.
    """

    def __init__(self, kind, path, fields, commands, number=None, description=None, feature=None,
                 refused=None):
        self.kind = kind
        self.path = tuple(path)
        self.fields = dict(fields or {})
        self.commands = list(commands)
        self.number = number
        self.description = description
        self.feature = feature
        # The reason this change was refused, when the guard held it. A refused change has no
        # commands: nothing is sent for it, and the reason says why.
        self.refused = refused

    def __repr__(self):
        return f"Change({self.kind} {self.number or ''} {self.commands})"

    def as_dict(self):
        """The change as plain data, for the report and for the tests."""
        return {"kind": self.kind, "number": self.number, "description": self.description,
                "feature": self.feature, "path": [list(step) if isinstance(step, tuple) else step
                                                  for step in self.path],
                "fields": self.fields, "commands": list(self.commands), "refused": self.refused}


# --- the features -------------------------------------------------------------------------------------------

def _check(state, path, fields):
    """The guard's check, on the guard of the router this push is for.

    The guard's facts (which network is the management network, and what the management address is)
    belong to one router and not to the process, so the guard that knows them travels with the state.
    When there is none, the default guard is used.
    """
    ctx = (state or {}).get("guard")
    return guard.check(path, fields, ctx)


def _check_management_network(config, state):
    """Refuse a controller config that moves the management network's address.

    The management network is the untagged one: the agent's SSH session runs over it. The agent
    never writes that address (the network is not in `wanted` above), but a config that asks for a
    different one is a lock-out the operator must hear about, not a change to drop on the floor.

    The check is the guard's own: the guard knows the management address of this router, read off
    its configuration. When the agent has not read the router yet, the guard knows nothing and
    there is nothing to compare the config against, so the config is left alone (and the agent
    does not write that address either).
    """
    management = [n for n in (config.get("networks") or []) if n.get("vlan") in (None, "", 0)]
    if not management:
        return
    ctx = (state or {}).get("guard")
    known = ctx.known_addresses() if ctx is not None else guard.DEFAULT.known_addresses()
    known = [k for k in known if k]
    if not known:
        return
    for network in management:
        address = network.get("ip_subnet")
        if not address:
            continue
        try:
            wanted = ipaddress.ip_interface(str(address))
        except ValueError:
            continue
        for one in known:
            try:
                have = ipaddress.ip_interface(str(one))
            except ValueError:
                continue
            if wanted.ip == have.ip:
                continue
            # The address the controller wants is not the one the agent reaches the router on.
            raise guard.LockOut(
                f"the management network's address is not changed by the agent: the agent's SSH session "
                f"runs over {guard.MGMT_INTERFACE} and it reaches the router on {have}, while the "
                f"controller's config asks for {wanted} (a lock-out there cannot be fixed from outside)"
            )


def networks(config, state):
    """The networks and the VLANs.

    Each network becomes a `vif` on the interface it is on, with the router's address on it and its
    description. The router's own interface (the untagged LAN) is not written: the agent does not own
    it, and the management VLAN's address is the guard's business anyway.

    The management network (the untagged one) is not written, but a controller config that **moves**
    it is not silently dropped: the guard refuses it, and the refusal says why. A config the agent
    quietly ignores is a config the operator believes was applied.
    """
    out = []
    wanted = [n for n in (config.get("networks") or []) if n.get("vlan") not in (None, "", 0)]
    for index, network in enumerate(wanted):
        vlan = int(network["vlan"])
        interface = network.get("interface") or guard.MGMT_INTERFACE
        address = network.get("ip_subnet")
        if not address:
            raise Refused(f"the network {network.get('name')!r} has no address; the agent will not guess one")
        cidr = _cidr(address, f"the network {network.get('name')!r}")
        description = own.describe(network.get("name") or f"vlan {vlan}")
        path = ("interfaces", ("ethernet", interface), ("vif", str(vlan)))
        fields = {"address": cidr, "description": description}
        # The guard runs before anything is rendered: a change to the management interface's addresses
        # is refused here, not on the router.
        _check(state, path, fields)
        commands = [
            f"set interfaces ethernet {_t(interface)} vif {vlan} address {_q(cidr)}",
            f"set interfaces ethernet {_t(interface)} vif {vlan} description {_q(description)}",
        ]
        out.append(Change("network", path, fields, commands, number=str(vlan),
                          description=description, feature="networks"))
    return out


def dhcp(config, state):
    """The DHCP scopes and their static mappings.

    A scope is a `shared-network-name` with a `subnet` in it: the subnet's default router, its DNS
    servers, its domain name, its lease time and its address range. A static mapping is a
    `static-mapping` in the subnet, with the name, the address and the MAC address.

    The scope's name is the agent's own: the router's scopes are named by hand (`LAN`, `GuestLAN`), and
    the agent writes its own scopes with its tag in the name, so it can tell them apart later.
    """
    out = []
    wanted = [n for n in (config.get("networks") or []) if n.get("dhcpd_enabled")]
    for index, network in enumerate(wanted):
        vlan = int(network.get("vlan") or 0)
        subnet = _network(network.get("ip_subnet"), f"the network {network.get('name')!r}")
        start = network.get("dhcpd_start")
        stop = network.get("dhcpd_stop")
        if not start or not stop:
            raise Refused(f"the network {network.get('name')!r} has no DHCP range; the agent will not guess one")
        pool = f"{own.TAG}vlan{vlan}".replace(" ", "")
        description = own.describe(network.get("name") or f"vlan {vlan}")
        path = ("service", "dhcp-server", ("shared-network-name", pool), ("subnet", subnet))
        fields = {
            "default-router": network.get("dhcpd_gateway") or _gateway_of(subnet),
            "dns-server": network.get("dhcpd_dns_1"),
            "lease": str(network.get("dhcpd_leasetime") or 86400),
            # The address range is a block of its own in the router's configuration, and the block's
            # name is the first address: `start 198.18.2.10 { stop 198.18.2.75 }`. The key carries the name
            # so that the block is written the way the router writes it.
            f"start {start}": {"stop": str(stop)},
        }
        # The guard runs before anything is rendered. A scope the guard holds is *this* scope only: the
        # other scopes of the other networks are the agent's to write, so a held scope is skipped and
        # the rest of the feature still goes out.
        try:
            _check(state, path, fields)
        except guard.LockOut as exc:
            out.append(Change("dhcp_scope", path, fields, [], number=pool,
                              description=description, feature="dhcp", refused=str(exc)))
            continue
        commands = [
            f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} "
            f"default-router {_q(fields['default-router'])}",
            f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} "
            f"start {_q(start)} stop {_q(stop)}",
            f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} lease {_q(fields['lease'])}",
        ]
        if fields["dns-server"]:
            commands.append(f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} "
                            f"dns-server {_q(fields['dns-server'])}")
        out.append(Change("dhcp_scope", path, fields, commands, number=pool,
                          description=description, feature="dhcp"))
        # The static mappings of the scope.
        for mapping in (network.get("dhcpd_static_mappings") or []):
            mac = mapping.get("mac")
            address = mapping.get("ip")
            if not mac or not address:
                raise Refused(f"a static mapping of the network {network.get('name')!r} has no address or "
                              f"no MAC address; the agent will not write a half a mapping")
            name = f"{own.TAG}{mapping.get('name') or mac}".replace(" ", "_")
            mpath = path + (("static-mapping", name),)
            mfields = {"ip-address": str(address), "mac-address": str(mac).lower()}
            _check(state, mpath, mfields)
            mcommands = [
                f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} "
                f"static-mapping {_q(name)} ip-address {_q(mfields['ip-address'])}",
                f"set service dhcp-server shared-network-name {_q(pool)} subnet {_q(subnet)} "
                f"static-mapping {_q(name)} mac-address {_q(mfields['mac-address'])}",
            ]
            out.append(Change("dhcp_mapping", mpath, mfields, mcommands, number=name,
                              description=own.describe(mapping.get("name") or mac), feature="dhcp"))
    return out


def _gateway_of(subnet):
    """The first usable address of a subnet: the router's own address on it."""
    network = ipaddress.ip_network(subnet, strict=False)
    return str(network.network_address + 1)


def dns(config, state):
    """The DNS forwarding: the interfaces the resolver listens on, and the upstream servers.

    The router's own `listen-on` lines are the operator's: the agent adds its own interfaces and never
    removes the ones that are there.
    """
    wanted = config.get("dns") or {}
    listen_on = [str(x) for x in (wanted.get("listen_on") or [])]
    if not listen_on:
        return []
    path = ("service", "dns", "forwarding")
    fields = {"listen-on": ",".join(listen_on)}
    _check(state, path, fields)
    commands = [f"set service dns forwarding listen-on {_q(interface)}" for interface in listen_on]
    return [Change("dns", path, fields, commands, number="dns", description=own.describe("DNS forwarding"),
                   feature="dns")]


def wan(config, state):
    """The WAN's own settings.

    The WAN's addressing is what the lock-out guard holds: the router reaches the internet over eth0,
    and a change there cannot be fixed from outside. So this feature does not write anything. It says
    what the router's WAN is, and it refuses to write the addressing: the reason is the guard's.

    The `wan` feature flag is therefore a flag on a refusal, not on a write. It exists so the operator can
    turn the WAN's own settings on and see what the agent says about them, without the agent ever
    touching eth0's address.
    """
    wanted = config.get("wan") or {}
    mode = str(wanted.get("mode") or "dhcp").lower()
    if mode not in ("dhcp", "static"):
        raise Refused(f"the WAN's mode {mode!r} is not one the agent knows: dhcp or static")
    if mode == "static":
        raise Refused(
            "the WAN's addressing is not changed by the agent: the router reaches the internet over eth0 "
            "and a lock-out there cannot be fixed from outside (a static WAN address is not pushed)")
    # The guard refuses the path: the WAN's addressing is held. The refusal is the honest answer, and
    # it names the guard's reason rather than pretending the agent wrote something.
    path = ("interfaces", ("ethernet", guard.WAN_INTERFACE))
    fields = {"address": "dhcp"}
    _check(state, path, fields)
    return []


def port_forwards(config, state):
    """The port-forwarding rules.

    A rule is a `port-forward rule N`: its description, the protocol, the port on the WAN and the
    address and port it forwards to. The agent's own rules are numbered from 5000 up, so they are told
    apart from the router's own ones (`rule 1`, `rule 2` in the capture).
    """
    out = []
    for index, rule in enumerate(config.get("port_forwards") or []):
        port = rule.get("forwarding_port")
        target = rule.get("forwarding_ip")
        if not port or not target:
            raise Refused(f"the port forward {rule.get('name')!r} has no port or no target address; the agent "
                          f"will not write a half a rule")
        # A forward is written with everything the controller's rule says, or not at all. A condition the agent
        # cannot write (a source limit, a destination address) would make the forward match more than the
        # controller's rule does, and a forward is a hole in the router's firewall: no forward is written, and
        # the reason names the rule.
        if rule.get("unsupported"):
            raise Refused(f"the port forward {rule.get('name')!r} has {', '.join(rule['unsupported'])}, which "
                          f"EdgeOS's port-forward rule cannot hold; no port forward is written, because writing "
                          f"it without would open the port to more than the controller's rule does")
        protocol = FORWARD_PROTOCOLS.get(str(rule.get("protocol") or "tcp_udp").lower())
        if protocol is None:
            raise Refused(f"the port forward {rule.get('name')!r} has the protocol {rule.get('protocol')!r}, "
                          f"which is not one EdgeOS has: tcp, udp or tcp_udp")
        for what, value in (("port", port), ("target port", rule.get("forwarding_port_to") or port)):
            if not PORTS.match(str(value)):
                raise Refused(f"the port forward {rule.get('name')!r} has the {what} {value!r}, which is not a port, "
                              f"a range or a list")
        _address(target, f"the target of the port forward {rule.get('name')!r}")
        number = _rule_number(index, "port_forward")
        description = own.describe(rule.get("name") or f"port {port}")
        path = ("port-forward", ("rule", number))
        fields = {
            "description": description,
            "protocol": protocol,
            "original-port": str(port),
            "forward-to": {"address": str(target), "port": str(rule.get("forwarding_port_to") or port)},
        }
        _check(state, path, fields)
        commands = [
            f"set port-forward rule {number} description {_q(description)}",
            f"set port-forward rule {number} protocol {_q(protocol)}",
            f"set port-forward rule {number} original-port {_q(port)}",
            f"set port-forward rule {number} forward-to address {_q(target)}",
            f"set port-forward rule {number} forward-to port {_q(rule.get('forwarding_port_to') or port)}",
        ]
        out.append(Change("port_forward", path, fields, commands, number=number,
                          description=description, feature="port_forwards"))
    return out


def static_routes(config, state):
    """The static routes.

    EdgeOS keeps them under `protocols static`: `route <network> next-hop <address> [distance <n>]`, and
    `interface-route <network> next-hop-interface <interface> [distance <n>]` for a route that leaves by an
    interface. A route with a next hop is a `route`; one with only an interface is an `interface-route`. The default
    route is the lock-out guard's: it is refused here, always.
    """
    out = []
    for index, route in enumerate(config.get("routes") or []):
        destination = route.get("static-route_network") or route.get("destination")
        next_hop = route.get("static-route_nexthop") or route.get("next_hop")
        if not destination:
            raise Refused("a static route has no destination; the agent will not guess one")
        network = _network(destination, "a static route's destination")
        fields = {"destination": network}
        if next_hop:
            fields["next-hop"] = _address(next_hop, "a static route's next hop")
        interface = route.get("static-route_interface") or route.get("interface")
        if interface:
            fields["interface"] = str(interface)
        distance = route.get("static-route_distance")
        if distance:
            try:
                fields["distance"] = str(int(distance))
            except (TypeError, ValueError):
                raise Refused(f"a static route's distance: {distance!r} is not a number") from None
        if "next-hop" not in fields and "interface" not in fields:
            raise Refused(f"the static route to {network} has neither a next hop nor an interface; "
                          f"the agent will not guess one")
        kind = "route" if "next-hop" in fields else "interface-route"
        path = ("protocols", "static", (kind, network))
        # The default route is refused here: it is the router's only way out.
        _check(state, path, fields)
        number = str(index)
        description = own.describe(f"route {network}")
        if kind == "route":
            command = f"set protocols static route {_q(network)} next-hop {_q(fields['next-hop'])}"
        else:
            command = f"set protocols static interface-route {_q(network)} next-hop-interface {_q(fields['interface'])}"
        if "distance" in fields:
            command += f" distance {_q(fields['distance'])}"
        out.append(Change("static_route", path, fields, [command], number=number,
                          description=description, feature="static_routes"))
    return out


def nat(config, state):
    """The NAT rules: the masquerade for the WAN.

    The agent's masquerade is `service nat rule 5100`: a number of its own, and a description with its
    tag. The router's own masquerade (`rule 5000` in the capture) is not the agent's and is never
    written or deleted.

    A NAT rule that is not a masquerade (a source NAT, a destination NAT) is refused: EdgeOS has those,
    but the controller's gateway config does not describe them, and the agent will not invent one.
    """
    wanted = config.get("nat") or {}
    if not wanted.get("masquerade"):
        return []
    interface = wanted.get("interface") or guard.WAN_INTERFACE
    number = _rule_number(0, "nat_rule")
    description = own.describe("masquerade for the WAN")
    path = ("service", "nat", ("rule", number))
    fields = {"type": "masquerade", "outbound-interface": interface, "description": description}
    _check(state, path, fields)
    commands = [
        f"set service nat rule {number} type 'masquerade'",
        f"set service nat rule {number} outbound-interface {_q(interface)}",
        f"set service nat rule {number} description {_q(description)}",
    ]
    return [Change("nat", path, fields, commands, number=number, description=description, feature="nat")]


def firewall(config, state):
    """The firewall policy, as the WAN_IN and WAN_LOCAL rule sets.

    The controller's rules are written into the rule set they belong to, numbered from 5000 up with the
    agent's tag in the description. The router's own rules (1 and 2 in the capture) are never written
    and never deleted: they are what keeps the router's own traffic working.

    The rule sets' own `default-action` is the router's: the agent does not change it, because dropping
    or accepting everything is a decision about the router's own traffic, not about the controller's
    policy. A rule that says "block everything" is written as a rule inside the set, where the
    controller's policy belongs.
    """
    out = []
    rules = config.get("firewall") or []
    per_set = {}
    for rule in rules:
        per_set.setdefault(str(rule.get("ruleset") or WAN_IN), []).append(rule)
    for ruleset in sorted(per_set):
        if ruleset not in (WAN_IN, WAN_LOCAL):
            raise Refused(f"the rule set {ruleset!r} is not one EdgeOS has: it has {WAN_IN} and {WAN_LOCAL}")
        for index, rule in enumerate(per_set[ruleset]):
            # A rule is written with every condition the controller's rule has, or the feature is refused as a
            # whole: a rule without its conditions matches more than the controller's does ("allow established" as
            # "accept all" opens the router), and a policy with a rule missing is not the policy.
            if rule.get("unsupported"):
                raise Refused(f"the firewall rule {rule.get('name')!r} has {', '.join(rule['unsupported'])}, which "
                              f"the agent cannot write; no firewall rule is written, because the rule set would "
                              f"not be the controller's policy")
            action = ACTIONS.get(str(rule.get("action") or "").lower())
            if action is None:
                raise Refused(f"the firewall rule {rule.get('name')!r} has the action {rule.get('action')!r}, "
                              f"which is not one EdgeOS has: accept, drop or reject")
            protocol = PROTOCOLS.get(str(rule.get("protocol") or "all").lower())
            if protocol is None:
                raise Refused(f"the firewall rule {rule.get('name')!r} has the protocol {rule.get('protocol')!r}, "
                              f"which the agent does not write (all, tcp, udp, tcp_udp or icmp); no firewall "
                              f"rule is written")
            states = list(rule.get("states") or [])
            for state_name in states:
                if state_name not in STATES:
                    raise Refused(f"the firewall rule {rule.get('name')!r} has the connection state "
                                  f"{state_name!r}, which EdgeOS does not have; no firewall rule is written")
            ports = {}
            for side in ("source", "destination"):
                value = rule.get(f"{side}_port")
                if value is None:
                    continue
                if protocol not in ("tcp", "udp", "tcp_udp") or not PORTS.match(str(value)):
                    raise Refused(f"the firewall rule {rule.get('name')!r} has the {side} port {value!r} with the "
                                  f"protocol {protocol}: a port needs tcp, udp or tcp_udp and a port, a range or a "
                                  f"list; no firewall rule is written")
                ports[side] = str(value)
            number = _rule_number(index, "firewall_rule")
            description = own.describe(rule.get("name") or f"rule {index + 1}")
            path = ("firewall", ("name", ruleset), ("rule", number))
            fields = {"action": action, "description": description, "protocol": protocol}
            source = rule.get("source")
            if source:
                fields["source"] = str(source)
            destination = rule.get("destination")
            if destination:
                fields["destination"] = str(destination)
            if states:
                fields["state"] = ",".join(sorted(states))
            for side, value in ports.items():
                fields[f"{side}_port"] = value
            _check(state, path, fields)
            commands = [
                f"set firewall name {_t(ruleset)} rule {number} action {_q(action)}",
                f"set firewall name {_t(ruleset)} rule {number} protocol {_q(protocol)}",
                f"set firewall name {_t(ruleset)} rule {number} description {_q(description)}",
            ]
            if source:
                commands.append(f"set firewall name {_t(ruleset)} rule {number} source address {_q(source)}")
            if destination:
                commands.append(f"set firewall name {_t(ruleset)} rule {number} destination address {_q(destination)}")
            for state_name in sorted(states):
                commands.append(f"set firewall name {_t(ruleset)} rule {number} state {state_name} 'enable'")
            for side, value in ports.items():
                commands.append(f"set firewall name {_t(ruleset)} rule {number} {side} port {_q(value)}")
            out.append(Change("firewall_rule", path, fields, commands, number=number,
                              description=description, feature="firewall"))
    return out


# The translators, by the feature they belong to.
TRANSLATORS = {
    "networks": networks,
    "dhcp": dhcp,
    "dns": dns,
    "wan": wan,
    "port_forwards": port_forwards,
    "static_routes": static_routes,
    "nat": nat,
    "firewall": firewall,
}



# --- what is on the router already ---------------------------------------------------------------------------

# The features whose changes are written together or not at all: a firewall with a rule missing is not the
# controller's policy, and a port forward list with one missing is not either.
WHOLE_FEATURES = ("firewall", "port_forwards")


def _running_index(running):
    """What the router has now, as the lookups the checks need, from the seed (agent/edgeos_seed.py)."""
    vifs = {}
    for name, record in ((running or {}).get("interfaces") or {}).items():
        for vif in record.get("vlans") or []:
            vifs[(name, str(vif.get("vlan")))] = vif.get("description") or ""
    scopes = list((running or {}).get("dhcp") or [])
    rules = {}
    for ruleset in ((running or {}).get("firewall") or {}).get("rulesets") or []:
        for rule in ruleset.get("rules") or []:
            rules[("firewall_rule", ruleset.get("name"), str(rule.get("number")))] = rule.get("description") or ""
    for rule in (running or {}).get("nat") or []:
        rules[("nat_rule", None, str(rule.get("number")))] = rule.get("description") or ""
    for rule in ((running or {}).get("port_forwards") or {}).get("rules") or []:
        rules[("port_forward", None, str(rule.get("number")))] = rule.get("description") or ""
    return vifs, scopes, rules


def _conflict(change, vifs, scopes, rules):
    """Why a change would write over something on the router that is not the agent's, or None.

    The agent writes an object it owns (agent/edgeos_own.py: its tag in the description, its number range, its pool
    name) and nothing else. A `set` on an object that is there already does not make a new one: it changes the
    existing one, so a vif the operator made by hand would get the agent's description and address, and a second
    scope for the same subnet would make the DHCP server refuse its configuration.
    """
    path = change.path
    if change.kind == "network":
        interface, vlan = path[1][1], path[2][1]
        existing = vifs.get((interface, str(vlan)))
        if existing is not None and not own.tagged(existing):
            return (f"{interface} vif {vlan} is on the router already ({existing or 'no description'!r}) and is not "
                    f"the agent's, so the agent does not rewrite it")
    elif change.kind == "dhcp_scope":
        pool, subnet = path[2][1], path[3][1]
        for scope in scopes:
            if scope.get("subnet") == subnet and scope.get("pool") != pool:
                return (f"the router has a DHCP scope for {subnet} already (in {scope.get('pool')!r}), and a second "
                        f"scope for the same subnet is not written")
    elif change.kind == "dhcp_mapping":
        pool, name = path[2][1], path[4][1]
        mac, address = change.fields.get("mac-address"), change.fields.get("ip-address")
        for scope in scopes:
            for mapping in scope.get("static_mappings") or []:
                if scope.get("pool") == pool and mapping.get("name") == name:
                    continue
                if (mac and str(mapping.get("mac") or "").lower() == mac) or (address and mapping.get("ip") == address):
                    return (f"the router has a static mapping for {mac or address} already ({mapping.get('name')!r} "
                            f"in {scope.get('pool')!r}), and a second one is not written")
    elif change.kind in own.NUMBERED_KINDS or change.kind == "nat":
        kind = "nat_rule" if change.kind == "nat" else change.kind
        ruleset = path[1][1] if kind == "firewall_rule" else None
        existing = rules.get((kind, ruleset, str(change.number)))
        if existing is not None and not own.tagged(existing):
            where = f" in {ruleset}" if ruleset else ""
            return (f"rule {change.number}{where} is on the router already ({existing or 'no description'!r}) and is "
                    f"not the agent's (it carries no {own.TAG!r} tag), so the agent does not write over it")
    return None


def protect_existing(changes, running):
    """The changes that do not write over an object on the router that is not the agent's, and the refusals.

    `running` is the seed of the router's configuration. A change with a conflict is dropped, with the changes that
    are inside it (a scope's static mappings); for the features in WHOLE_FEATURES the whole feature is dropped, so a
    firewall is never written with a rule missing. With `running` None the check is not made.
    """
    if running is None:
        return list(changes), []
    vifs, scopes, rules = _running_index(running)
    conflicts = {}
    for change in changes:
        reason = _conflict(change, vifs, scopes, rules)
        if reason:
            conflicts[id(change)] = reason
    if not conflicts:
        return list(changes), []
    kept, refused, dropped_features, dropped_paths = [], [], set(), []
    for change in changes:
        reason = conflicts.get(id(change))
        if reason and any(change.path[:len(prefix)] == prefix for prefix in dropped_paths):
            continue          # inside a scope that is held already: the scope's refusal says it
        if reason and change.feature in WHOLE_FEATURES and change.feature not in dropped_features:
            dropped_features.add(change.feature)
            refused.append({"feature": change.feature, "kind": "foreign",
                            "reason": f"{reason}; no {change.feature.replace('_', ' ')} are written, because the "
                                      f"result would not be the controller's"})
        elif reason and change.feature not in WHOLE_FEATURES:
            dropped_paths.append(change.path)
            refused.append({"feature": change.feature, "kind": "foreign", "reason": reason,
                            "kind_of_change": change.kind, "number": change.number})
    for change in changes:
        if change.feature in dropped_features:
            continue
        if any(change.path[:len(prefix)] == prefix for prefix in dropped_paths):
            continue
        kept.append(change)
    return kept, refused


# --- the whole push ------------------------------------------------------------------------------------------

def translate(config, env, ctx=None, running=None, record=None):
    """The whole translation: the changes, the refusals and the report.

    `config` is the controller's gateway config (the shape at the top of this module) and `env` the
    agent's environment, which says which features are on.

    `ctx` is the guard of the router this push is for (agent/edgeos_guard.py): it knows which network
    is the management network. It is None when the caller has no router of its own, and then the
    default guard is used.

    The result is a dict:

      * `changes`: the changes the agent would make, in the order they are made.
      * `refused`: the things that were refused, each with its reason.
      * `features`: the flags: what was on, what was off, and whether the push is armed at all.
      * `unsupported`: the features EdgeOS cannot express, with their reasons.
      * `skipped`: the parts of the controller's config that are not written, with the reason for each.

    `running` is the seed of the router's own configuration (agent/edgeos_seed.py), when the caller has read it: a
    change that would write over an object on the router that is not the agent's is refused (protect_existing), and
    the changes are made into a plan (agent/edgeos_plan.py): what the router has already as the controller asks for is
    not sent (`unchanged`), an object the controller changed is replaced, one the controller no longer has is deleted
    (`deletes`), and one that was changed by hand is reported (`drift`). `record` is what the agent last wrote
    (agent/edgeos_record.py): without it nothing is deleted that has no tag to show it is the agent's, and an object
    that differs from what is asked is drift.

    Nothing is sent anywhere. The caller decides whether to send the changes (agent/edgeos_apply.py),
    and it does not send them unless the apply flag is on and at least one feature flag is on.
    """
    config = config or {}
    state = flags.state(env)
    state["guard"] = ctx
    changes = []
    refused = []
    # The lock-out check runs before the feature flags: a config that moves the management network
    # is refused whether or not the operator turned a feature on. A lock-out is not a feature the operator
    # may leave on, and the refusal must be visible even with every flag off.
    try:
        _check_management_network(config, state)
    except guard.LockOut as exc:
        refused.append({"feature": "networks", "reason": str(exc), "kind": "lock-out"})
    for name in flags.FEATURE_NAMES:
        if name not in state["enabled"]:
            continue
        try:
            changes.extend(TRANSLATORS[name](config, state))
        except Unsupported as exc:
            refused.append({"feature": name, "reason": exc.reason, "kind": "unsupported"})
        except guard.LockOut as exc:
            refused.append({"feature": name, "reason": str(exc), "kind": "lock-out"})
        except Refused as exc:
            refused.append({"feature": name, "reason": exc.reason, "kind": "refused"})
        except (KeyError, TypeError, ValueError) as exc:
            refused.append({"feature": name, "reason": f"the config for this feature is not what the agent "
                                                        f"expects: {exc}", "kind": "refused"})
    # What is on the router already: an object that is not the agent's is not written over.
    changes, foreign = protect_existing(changes, running)
    refused.extend(foreign)
    # What the router has as the controller asks for is not sent again, what the controller changed is replaced,
    # and what it no longer has is deleted: from the features whose translation was not refused only.
    plan = None
    ok_features = []
    if running is not None:
        refused_features = {item["feature"] for item in refused}
        ok_features = [name for name in state["enabled"] if name not in refused_features]
        plan = plan_.make(changes, running, record, ok_features, config.get("present"), ctx)
        changes = plan.changes
        refused.extend(plan.refused)
    # The ownership check: only the agent's own objects may be written. Every change the translator
    # made carries the agent's own number and tag, so this holds; the check is here so that a change
    # from anywhere else cannot slip through.
    for change in changes:
        if change.number is not None and change.description is not None:
            own.check_writable({"kind": change.kind, "number": change.number,
                                "description": change.description})
    # A change the guard held is refused on its own: it is reported with its reason, and it is not
    # sent. The other changes of the same feature still are.
    for change in changes:
        if change.refused:
            refused.append({"feature": change.feature, "reason": change.refused, "kind": "lock-out",
                            "kind_of_change": change.kind, "number": change.number})
    return {
        "changes": changes,
        "ok_features": ok_features,
        "deletes": plan.deletes if plan else [],
        "unchanged": plan.unchanged if plan else [],
        "replaced": plan.replaced if plan else [],
        "drift": plan.drift if plan else [],
        "refused": refused,
        "features": state,
        "unsupported": flags.unsupported_report(),
        # What the controller's config has that the parser left out on purpose (a redirect on the LAN, an IPv6
        # rule): reported, never written.
        "skipped": list(config.get("skipped") or []),
        "apply": state["apply"],
    }


def commands_of(changes):
    """The commands of a list of changes, in order, as plain strings."""
    out = []
    for change in changes:
        out.extend(change.commands)
    return out
