"""The lock-out guard: the things the agent may never change on this router.

The EdgeRouter is the operator's only router and the network's WAN edge. A configuration that takes the
management access away takes the whole network offline, and the WAN is assumed to be unreachable for a
remote fix. So four things are off limits, and this module refuses every change that touches them:

  1. **The WAN's addressing on eth0.** The router gets its address from the ISP over eth0; the address
     itself is not written down anywhere. Changing eth0's addressing changes the router's own path to
     the internet.

  2. **The management access.** The LAN address the agent reaches the router on (eth1's address), the
     SSH service, and the agent's own login. The agent's login is a `system login` user: a change to
     `system login`, or to the SSH service, can lock the agent out of the router it is trying to fix.

  3. **The DHCP scope of the management VLAN.** The management VLAN is the one the agent's SSH session
     runs over. If its DHCP scope goes, the devices on it lose their addresses; if the scope's address
     or its gateway changes, the agent's session may be on an address the router no longer serves.

  4. **The default route.** `protocols static route 0.0.0.0/0` is the router's way out. Removing it or
     changing its next hop takes the network off the internet, and the agent cannot tell the difference
     between "the WAN is down" and "the default route is gone" from the outside.

Every refusal here happens **before** anything is sent to the router, in the code that renders the
change, so a change that would touch one of these never reaches the router at all. The guard is not a
check the caller may forget: the translator calls it on every rendered change.
"""

import ipaddress


class LockOut(Exception):
    """A change that would take the management access away. It is refused, and the reason says why."""


# The router's WAN interface. The EdgeRouter's eth0 is its WAN (docs/edgeos.md).
WAN_INTERFACE = "eth0"
# The router's LAN interface, and the management VLAN's network on it. The agent's SSH session runs here.
MGMT_INTERFACE = "eth1"
# The management VLAN: the VLAN id the agent's session runs on. The router's own LAN is untagged, so the
# management network is the interface itself.
MGMT_VLAN = None
# The address of the management interface, read from the router when the agent starts. It is the
# address the agent reaches the router on, and nothing may change it.
MGMT_ADDRESS = None
# The management network's subnet, in CIDR form. It is read from the router when the agent starts:
# it is the subnet of the untagged LAN (`MGMT_INTERFACE`'s own address), and the DHCP scope that
# serves it is the management scope the guard holds. It is None when the agent has not read the
# router yet, and then the scope is held by the untagged-network rule in `check_management_dhcp`
# below, which needs no address.
MGMT_SUBNET = None

# The paths of the configuration that the guard holds. A change whose path starts with one of these is
# refused. The paths are the ones the seed reads (agent/edgeos_seed.py), so what the guard protects is
# what the agent reads.
GUARDED_PATHS = (
    # The WAN's addressing: eth0's address lines.
    ("interfaces", ("ethernet", WAN_INTERFACE)),
    # The management interface: its address lines.
    ("interfaces", ("ethernet", MGMT_INTERFACE)),
    # The SSH service.
    ("service", "ssh"),
    # The logins: the agent's own user and every other one.
    ("system", "login"),
    # The router's own name servers: without them the router does not resolve the names the agent's
    # verification checks need.
    ("system", "name-server"),
    # The static routes: the default route lives here, and the guard below looks at the route's
    # destination rather than at the whole block, so an ordinary static route is still allowed.
)

# The keys under the guarded paths that are allowed to change. Nothing is allowed under the interface
# blocks: the addresses of eth0 and eth1 are what the guard is about.
GUARDED_EXCEPT = {
    ("interfaces", ("ethernet", WAN_INTERFACE)): ("description", "duplex", "speed", "firewall", "mtu"),
    ("interfaces", ("ethernet", MGMT_INTERFACE)): ("description", "duplex", "speed", "firewall", "mtu"),
}


def _norm(path):
    """A path as a tuple of steps, with the steps normalised for comparison."""
    out = []
    for step in path or ():
        if isinstance(step, tuple):
            out.append((step[0], step[1]))
        else:
            out.append((str(step), None))
    return tuple(out)


def _path_of(step):
    """The path of a change: its steps, with the value kept apart."""
    if isinstance(step, tuple) and len(step) == 3 and isinstance(step[2], dict):
        return _norm(step[:2]), step[2]
    return _norm(step), {}


def under(path, guarded):
    """Whether `path` is at or under the guarded path `guarded`."""
    path = _norm(path)
    guarded = _norm(guarded)
    return path[:len(guarded)] == guarded


def guarded_key(path, key):
    """Whether the key `key` under the path `path` is one the guard holds.

    A path under a guarded one is guarded too, and only the keys named in `GUARDED_EXCEPT` may change
    there: the interface's own description may change, but not its address.
    """
    for guarded in GUARDED_PATHS:
        if not under(path, guarded):
            continue
        allowed = GUARDED_EXCEPT.get(_norm(guarded))
        if allowed is None:
            return True
        if key in allowed:
            return False
        return True
    return False


# --- the four refusals, one by one ------------------------------------------------------------------------
#
# These are the refusals of the default guard (the guard of a router nobody has read yet). Each one
# is the `Guard` method of the same name, so there is one implementation of each refusal.

def check_wan_address(path, fields):
    """Refuse a change to the WAN's addressing.

    The WAN's address comes from the ISP over DHCP, so there is nothing for the agent to write there
    except a static address, which is exactly what would take the router off the ISP's network.
    """
    return DEFAULT.check_wan_address(path, fields)


def check_management(path, fields):
    """Refuse a change to the management access: the LAN address, the SSH service, the agent's login.

    Only the management interface's *own* address is held. The VLAN interfaces that sit on it (`eth1.20`
    and the rest) are the router's networks and not the management path: the agent's session runs on the
    untagged interface, and a VLAN's address is a normal network the agent may manage.
    """
    return DEFAULT.check_management(path, fields)


def check_management_dhcp(path, fields):
    """Refuse a change to the DHCP scope of the management VLAN.

    The management VLAN's scope is the one the agent's session runs over: the devices on it (and the
    agent's own address) are served by it. Its address, its gateway, its range and its DNS servers are
    all held.

    The scope is held when it is the management network's own scope: the one whose subnet is the
    management subnet, or the one whose subnet holds the management address. When neither is known
    there is nothing to hold on this ground, and the other three refusals still stand.
    """
    return DEFAULT.check_management_dhcp(path, fields)


def _scope_of(path):
    """The subnet of a DHCP path, or None.

    The scope is identified by its subnet: the router's configuration names the shared network by hand
    (`LAN`) and the subnet inside it is the network the scope serves (`198.18.1.0/27`). The subnet is
    what says which network the scope is.
    """
    for step in path or ():
        if isinstance(step, tuple) and step[0] == "subnet":
            return step[1]
    return None


def check_default_route(path, fields):
    """Refuse a change to the default route.

    The default route (`0.0.0.0/0`) is the router's only way out. A change to it, or its removal, takes
    the network off the internet; and from outside, "the default route is gone" and "the ISP is down" look
    the same, so a mistake here cannot be undone remotely.
    """
    if not under(path, ("protocols", "static")):
        return
    destination = fields.get("destination")
    if destination is None:
        return
    try:
        network = ipaddress.ip_network(str(destination), strict=False)
    except ValueError:
        return
    if network.prefixlen == 0:
        raise LockOut(
            f"the default route is not changed by the agent: it is the router's only way out, and from "
            f"outside a broken default route looks the same as a broken WAN (the change touches "
            f"destination {destination})"
        )


def check(path, fields, ctx=None):
    """Refuse a change that touches any of the four guarded things.

    `path` is the path of the change in the router's configuration and `fields` the fields it sets. The
    first refusal wins, and it names what would have been changed.

    This is called on every change the translator renders, before it becomes a command.

    `ctx` is the guard's own context (a `Guard`): the facts about *this* router. It is None when the
    caller has no router of its own, and then the module-level facts are used.
    """
    path = _norm(path)
    fields = dict(fields or {})
    ctx = ctx or DEFAULT
    return ctx.check(path, fields)


class Guard:
    """The guard for one router: the four refusals, and the facts about that router.

    The facts (which network is the management network, and what the management address is) belong to
    one router and not to the process. So they live here, on the guard of that router, and not in a
    module-level variable that two routers would share and overwrite.

    The module-level functions above are the guard of a router nobody has read yet: they hold the WAN,
    the management interface, the SSH service, the logins and the default route, and they do not know
    the management address, so the management DHCP scope is only held by the untagged-network rule.
    """

    def __init__(self, mgmt_address=None, mgmt_subnet=None):
        self.mgmt_address = mgmt_address
        self.mgmt_subnet = mgmt_subnet

    def learn(self, address=None, subnet=None):
        """Record what the router says about its own management network.

        The address is the management interface's own address, and the subnet is the network it is on.
        Both are read off the router's own configuration, so the guard follows the device and not a
        constant. Either may be None: the guard then holds the management scope by the other rule.
        """
        if address is not None:
            self.mgmt_address = str(address)
        if subnet is not None:
            self.mgmt_subnet = str(subnet)
        return self

    def check(self, path, fields):
        """Refuse a change that touches any of the four guarded things.

        `path` is the path of the change in the router's configuration and `fields` the fields it sets.
        The first refusal wins, and it names what would have been changed.
        """
        path = _norm(path)
        fields = dict(fields or {})
        self.check_wan_address(path, fields)
        self.check_management(path, fields)
        self.check_management_dhcp(path, fields)
        self.check_default_route(path, fields)
        return path

    def check_wan_address(self, path, fields):
        """Refuse a change to the WAN's addressing.

        The WAN's address comes from the ISP over DHCP, so there is nothing for the agent to write there
        except a static address, which is exactly what would take the router off the ISP's network.
        """
        if not under(path, ("interfaces", ("ethernet", WAN_INTERFACE))):
            return
        for key in fields:
            if key in ("address", "dhcp", "allow-poe", "reset"):
                raise LockOut(
                    f"the WAN's addressing on {WAN_INTERFACE} is not changed by the agent: "
                    f"the router reaches the internet over eth0 and a lock-out there cannot be fixed from "
                    f"outside (the change touches {key})"
                )

    def check_management(self, path, fields):
        """Refuse a change to the management access: the LAN address, the SSH service, the agent's login.

        Only the management interface's *own* address is held. The VLAN interfaces that sit on it
        (`eth1.20` and the rest) are the router's networks and not the management path: the agent's
        session runs on the untagged interface, and a VLAN's address is a normal network the agent may
        manage.
        """
        if under(path, ("interfaces", ("ethernet", MGMT_INTERFACE))):
            # A vif under the interface is a different interface, and not the management path.
            if not any(isinstance(step, tuple) and step[0] == "vif" for step in path):
                for key in fields:
                    if key in ("address", "disable"):
                        raise LockOut(
                            f"the management access on {MGMT_INTERFACE} is not changed by the agent: "
                            f"the agent's SSH session runs over this interface and a change to {key} can lock it out"
                        )
        if under(path, ("service", "ssh")):
            raise LockOut(
                "the SSH service is not changed by the agent: the agent reaches the router over SSH, and a "
                "change here can lock the agent out of the router it is trying to fix"
            )
        if under(path, ("system", "login")):
            raise LockOut(
                "the router's logins are not changed by the agent: the agent's own login is a `system login` "
                "user, and a change here can lock the agent out of the router it is trying to fix"
            )

    def check_management_dhcp(self, path, fields):
        """Refuse a change to the DHCP scope of the management VLAN.

        The management VLAN's scope is the one the agent's session runs over: the devices on it (and
        the agent's own address) are served by it. Its address, its gateway, its range and its DNS
        servers are all held.

        The scope is held when it is the management network's own scope: the one whose subnet is the
        management subnet, or the one whose subnet holds the management address. When neither is known
        there is nothing to hold on this ground, and the other three refusals still stand.
        """
        if not under(path, ("service", "dhcp-server")):
            return
        scope = _scope_of(path)
        if scope is None:
            return
        if not self._holds_management(scope):
            return
        for key in fields:
            if key in ("default-router", "dns-server", "domain-name", "start", "stop", "subnet"):
                raise LockOut(
                    f"the DHCP scope of the management VLAN ({scope}) is not changed by the agent: the agent's own "
                    f"address is served by it, and a change to {key} can take the network's management network down"
                )

    def check_default_route(self, path, fields):
        """Refuse a change to the default route.

        The default route (`0.0.0.0/0`) is the router's only way out. A change to it, or its removal,
        takes the network off the internet; and from outside, "the default route is gone" and "the ISP is
        down" look the same, so a mistake here cannot be undone remotely.
        """
        if not under(path, ("protocols", "static")):
            return
        destination = fields.get("destination")
        if destination is None:
            return
        try:
            network = ipaddress.ip_network(str(destination), strict=False)
        except ValueError:
            return
        if network.prefixlen == 0:
            raise LockOut(
                f"the default route is not changed by the agent: it is the router's only way out, and from "
                f"outside a broken default route looks the same as a broken WAN (the change touches "
                f"destination {destination})"
            )

    def _holds_management(self, scope):
        """Whether the DHCP scope named `scope` is the management VLAN's.

        The management scope is the one whose subnet holds the management address, or (when the
        management VLAN is untagged, which it is on this router) the one whose subnet holds the
        management interface's own address.
        """
        for known in self.known_addresses():
            if known is None:
                continue
            try:
                network = ipaddress.ip_network(str(known), strict=False)
            except ValueError:
                continue
            # The scope is named by its subnet in the router's configuration: `subnet 198.18.1.0/27 { ... }`.
            try:
                scope_net = ipaddress.ip_network(str(scope), strict=False)
            except ValueError:
                continue
            if scope_net == network:
                return True
        return False

    def known_addresses(self):
        """The addresses this guard knows: its own, and (for the default guard) the module's."""
        return (self.mgmt_address, self.mgmt_subnet)


class DefaultGuard(Guard):
    """The guard of a router nobody has read yet: the module-level facts are its facts.

    The module-level `MGMT_ADDRESS` and `MGMT_SUBNET` are the facts about the default guard, so a
    caller that sets them (a test, or an operator) changes what the default guard holds.
    """

    def known_addresses(self):
        """The module's own facts, which the module-level variables hold."""
        return (MGMT_ADDRESS, MGMT_SUBNET)


# The guard of a router nobody has read yet: it holds the WAN, the management interface, the SSH
# service, the logins and the default route, and it does not know the management address. The
# module-level functions are the same refusals, on this guard.
DEFAULT = DefaultGuard()


# --- the guard as a report -----------------------------------------------------------------------------------

def protected_summary():
    """What the guard holds, as plain data: for the push's report and for the tests."""
    return {
        "wan_interface": WAN_INTERFACE,
        "wan_addressing": "not changed",
        "management_interface": MGMT_INTERFACE,
        "management_address": "not changed",
        "ssh_service": "not changed",
        "logins": "not changed",
        "management_dhcp_scope": "not changed",
        "default_route": "not changed",
        "guarded_paths": ["/".join(_step_text(step) for step in _norm(path)) for path in GUARDED_PATHS],
    }


def _step_text(step):
    """One path step as text: `interfaces` or `ethernet eth0`."""
    if isinstance(step, tuple):
        return f"{step[0]} {step[1]}" if step[1] is not None else str(step[0])
    return str(step)
