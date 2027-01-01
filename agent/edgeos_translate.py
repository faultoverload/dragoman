"""The controller's gateway config -> the EdgeOS commands that would make the router do it.

This module is a pure translator: it takes the config and the router's own state and gives back the
EdgeOS command sets, the refusals and the plan. It never talks to the router and never decides whether
to send anything: the caller does that (agent/edgeos_apply.py), and it does it in a dry run until the
owner turns the apply flag on.

**The input.** The config is the controller's view of the gateway, in the shape agent/edgeos_cfg.py makes of the
document the controller sends: here, `routes`, a list of the static routes: each with `static-route_network`,
`static-route_nexthop`, `static-route_interface` and `static-route_distance`. The translator accepts this shape, and
nothing else. A config it does not understand is a refusal, not a guess.

**The rules.**

  * **Every feature is behind its own flag, and every flag is off by default** (agent/edgeos_flags.py).
    A feature that is off is not rendered and not claimed: the report says which features were off.
  * **Every change is checked against the lock-out guard** (agent/edgeos_guard.py) before it is
    rendered. A change that would touch the WAN's addressing, the management access, the management
    VLAN's DHCP scope or the default route is refused, and the refusal names the thing.
  * **Only the agent's own objects are written** (agent/edgeos_plan.py, agent/edgeos_record.py): a static route has
    no description to put the agent's tag in, so the record of what the agent wrote says which routes are its own;
    a route the router has and the record does not is the router's and is never written over or deleted.
  * **What EdgeOS cannot express is refused with its reason** (agent/edgeos_flags.py): never a silent
    no-op.

The form for a static route, `protocols static route <network> next-hop <address>`, is EdgeOS's documented one: this
router's configuration has no static route to read it from, so the syntax is checked against the parser in
agent/edgeos_config.py and has not been run against a router (see docs/edgeos-rollout.md).
"""

import ipaddress
import re
import shlex

import edgeos_flags as flags
import edgeos_guard as guard
import edgeos_own as own
import edgeos_plan as plan_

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


def static_routes(config, state):
    """The static routes.

    EdgeOS keeps them under `protocols static`: `route <network> next-hop <address> [distance <n>]`. A network can have
    several next hops (a main and a backup), and each is a route of its own here. A route that leaves by an interface
    is refused, because UniFi's interface names are not the router's. The default route is the lock-out guard's: it is
    refused here, always.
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
            # UniFi's `eth0` and `eth1` are not the router's (the agent shows them swapped), so a route that leaves by an
            # interface could go out of the wrong port. It is refused until the names can be mapped; a next hop says
            # where the route goes without naming a port.
            raise Refused(f"the static route to {network} leaves by the interface {interface!s}: UniFi's interface "
                          f"names are not the router's, so the agent does not write it; use a next hop instead")
        distance = route.get("static-route_distance")
        if distance:
            try:
                fields["distance"] = str(int(distance))
            except (TypeError, ValueError):
                raise Refused(f"a static route's distance: {distance!r} is not a number") from None
        if "next-hop" not in fields:
            raise Refused(f"the static route to {network} has no next hop; the agent will not guess one")
        path = ("protocols", "static", ("route", network))
        # The default route is refused here: it is the router's only way out.
        _check(state, path, fields)
        number = str(index)
        description = own.describe(f"route {network}")
        command = f"set protocols static route {_q(network)} next-hop {_q(fields['next-hop'])}"
        if "distance" in fields:
            command += f" distance {_q(fields['distance'])}"
        out.append(Change("static_route", path, fields, [command], number=number,
                          description=description, feature="static_routes"))
    return out


# The translators, by the feature they belong to.
TRANSLATORS = {
    "static_routes": static_routes,
}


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

    `running` is the seed of the router's own configuration (agent/edgeos_seed.py), when the caller has read it: the
    changes are made into a plan (agent/edgeos_plan.py): what the router has already as the controller asks for is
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
