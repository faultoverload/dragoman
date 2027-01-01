"""The controller's gateway config -> the shape the translator takes.

The controller sends a gateway's configuration as `system_cfg`. For a gateway presented as a **UXG**
(UniFi Gateway Lite), which is the model this agent claims (docs/edgeos.md, "Which UniFi model to
present"), that text is **a JSON document**:

    {"udapi": { ... }, "ubntconf": "..."}

The `udapi` object holds the configuration in the UniFi OS "udapi" shape. This version of the write path reads one
section of it, and names the others in the report (`unknown`) instead of guessing at them:

  * `routes/static[]` — the static routes.

**What this module is for.** The translator (agent/edgeos_translate.py) is a pure function over a
config dict. This module is the adapter that produces that dict from what the controller actually
sends. It is deliberately small and it is deliberately strict: a section it does not understand is
left out and **named in the report**, never guessed at.

**What is not here.** The `ubntconf` half of the document (the classic USG tree) is not read: the
agent claims the UXG model, and the controller sends the udapi document to a UXG. A `system_cfg`
that is not a udapi document is refused with the reason, not half-parsed.

**PROVEN-IN-LAB**: the parsing of a captured udapi document (from a `udapi-net-cfg.json` captured off a UniFi OS
gateway). **UNPROVEN-ON-HARDWARE**: that the controller this agent talks to sends exactly this shape for the routes,
and that every key here is spelled as the controller spells it: the capture has no static route to read it from.
"""

import ipaddress
import json

# The sections of the udapi document the agent reads.
SECTION_ROUTES = "routes/static"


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


def _is_ipv6(value):
    """Whether a network or an address is IPv6. Anything that is not an address is not, and is the translator's to refuse."""
    if not value:
        return False
    try:
        return ipaddress.ip_network(str(value), strict=False).version == 6
    except ValueError:
        return False


def _int(value):
    """A whole number, or None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse(system_cfg):
    """The controller's gateway config -> the dict the translator takes.

    The result is the shape at the top of agent/edgeos_translate.py: `routes`. It also carries `present` (which
    sections the config had: a section it did not have says nothing about what is wanted, so the agent deletes nothing
    from it), `skipped` (the parts that were read and are not written, with the reason) and `unknown`: the sections of
    the udapi document the agent did not read. The push's report names them, so a configuration the agent only partly
    understood is visible rather than silent.
    """
    data = _udapi_of(system_cfg)

    routes = []
    skipped = []
    for route in _section(data, SECTION_ROUTES):
        if route.get("enabled") is False:
            continue
        destination = route.get("destination") or route.get("prefix")
        if not destination:
            continue
        next_hop = route.get("nextHop") or route.get("nexthop") or route.get("gateway")
        if _is_ipv6(destination) or _is_ipv6(next_hop):
            # EdgeOS keeps an IPv6 route under `route6`, not `route`: it would be refused and would hold the whole push.
            # It is listed as not written, and the IPv4 routes go on.
            skipped.append({"feature": "static_routes", "name": str(destination),
                            "reason": "an IPv6 route: the agent writes IPv4 static routes only"})
            continue
        entry = {"static-route_network": destination}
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

    # The sections the agent did not read. They are named, never ignored silently.
    known = {SECTION_ROUTES}
    unknown = sorted(name for name in data if name not in known and not name.startswith("version")
                     and name not in ("system", "unifi"))

    return {
        "routes": routes,
        "skipped": skipped,
        "present": {"routes": isinstance(data.get(SECTION_ROUTES), list)},
        "unknown": unknown,
    }
