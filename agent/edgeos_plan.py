"""What a push does to the objects the agent owns: write, replace, leave alone, delete, or hold.

The translator (agent/edgeos_translate.py) says what the controller's config asks for. This module compares that with
what is on the router (the seed of its configuration) and with what the agent last wrote (agent/edgeos_record.py), and
says what the push has to do about each object the agent owns: firewall rules, NAT rules, port forwards and static
routes. The other features (networks, DHCP, DNS, the WAN) are written with `set` as before and never deleted.

For one object, the router has one of four things:

  * **nothing**: the push writes it.
  * **what the controller asks for**: nothing to do, and nothing is sent for it.
  * **what the agent wrote last, and the controller has changed it**: the push replaces it (the old object is deleted
    and the new one set, in the same commit, so a field the controller dropped is gone too).
  * **something else**: somebody changed it by hand (or the agent has no record of what it wrote, and cannot say it
    did not): that is drift, and the push is held until the operator decides (`EDGEOS_OVERRIDE=1`).

An object of the agent's that the controller no longer has is deleted, if the router still has what the agent wrote.
Ownership is the tag and the number range for firewall rules, NAT rules and port forwards (agent/edgeos_own.py), and the
record for a static route, which has no description to put a tag in: a route on the router that the record does not have
is the router's own and is never written, replaced or deleted.

A feature that was refused is not deleted from: its translation is empty, which says nothing about what the controller
wants. The same for a section the controller's config does not have at all.
"""

import edgeos_guard as guard
import edgeos_own as own
import edgeos_record as record_

# The kind the router's objects have, by the kind of the translator's change.
KINDS = {"firewall_rule": "firewall_rule", "nat": "nat_rule", "port_forward": "port_forward",
         "static_route": "static_route"}
# The feature each kind belongs to, and the section of the controller's config that says what is wanted of it.
FEATURE = {"firewall_rule": "firewall", "nat_rule": "nat", "port_forward": "port_forwards",
           "static_route": "static_routes"}
SECTION = {"firewall_rule": "firewall", "nat_rule": "nat", "port_forward": "nat", "static_route": "routes"}


# --- the router's objects, in the translator's shape -------------------------------------------------------------

def _text(value):
    """A value as the router prints it: text, nothing for none/empty/false."""
    if value is None or value is False or value == "":
        return None
    return str(value)


def router_objects(current):
    """The objects of the kinds above on the router, as dicts of `kind`, `scope`, `number`, `description`, `fields`.

    The fields are the ones the translator renders and in its shape (a firewall rule's `state` is the enabled states,
    sorted and joined by commas; a port forward's `forward-to` is a dict), so an object the agent wrote reads back equal
    to what the translator asked for. Two fields the translator never writes are read too, when they are on: `log` and
    `disable`. A rule that somebody switched off by hand is a difference, not the rule the agent wrote.
    """
    out = []
    for ruleset in ((current or {}).get("firewall") or {}).get("rulesets") or []:
        for rule in ruleset.get("rules") or []:
            enabled = sorted(name for name, on in (rule.get("states") or {}).items() if on)
            fields = {"action": rule.get("action"), "description": rule.get("description"),
                      "protocol": rule.get("protocol")}
            for side in ("source", "destination"):
                part = rule.get(side) or {}
                if part.get("address"):
                    fields[side] = part["address"]
                if part.get("port"):
                    fields[f"{side}_port"] = part["port"]
            if enabled:
                fields["state"] = ",".join(enabled)
            if rule.get("log"):
                fields["log"] = "enable"
            if rule.get("disable"):
                fields["disable"] = "true"
            out.append({"kind": "firewall_rule", "scope": ruleset.get("name"), "number": str(rule.get("number")),
                        "description": rule.get("description"), "fields": fields})
    for rule in (current or {}).get("nat") or []:
        fields = {"type": rule.get("type"), "outbound-interface": rule.get("outbound_interface"),
                  "description": rule.get("description")}
        if rule.get("log"):
            fields["log"] = "enable"
        out.append({"kind": "nat_rule", "scope": "", "number": str(rule.get("number")),
                    "description": rule.get("description"), "fields": fields})
    for rule in ((current or {}).get("port_forwards") or {}).get("rules") or []:
        fields = {"description": rule.get("description"), "protocol": rule.get("protocol"),
                  "original-port": rule.get("original_port"),
                  "forward-to": {"address": rule.get("address"), "port": rule.get("port")}}
        if rule.get("disable"):
            fields["disable"] = "true"
        out.append({"kind": "port_forward", "scope": "", "number": str(rule.get("number")),
                    "description": rule.get("description"), "fields": fields})
    for route in (current or {}).get("static_routes") or []:
        if route.get("blackhole") or not route.get("destination"):
            continue
        fields = {"destination": route["destination"]}
        if route.get("next_hop"):
            fields["next-hop"] = route["next_hop"]
        if route.get("interface"):
            fields["interface"] = route["interface"]
        if route.get("distance") is not None:
            fields["distance"] = str(route["distance"])
        out.append({"kind": "static_route", "scope": "", "number": route["destination"], "description": None,
                    "fields": fields})
    return out


def normal(fields):
    """Fields as they are compared: text, with nothing for what is empty, and nested fields the same way."""
    out = {}
    for name, value in (fields or {}).items():
        if isinstance(value, dict):
            value = normal(value)
            if not value:
                continue
        else:
            value = _text(value)
            if value is None:
                continue
        out[name] = value
    return out


def same(a, b):
    """Whether two sets of fields are the same object."""
    return normal(a) == normal(b)


def kind_of(change):
    """The router kind of a translator change, or None for a change this module leaves alone."""
    return KINDS.get(change.kind)


def scope_of(change):
    """The rule set of a firewall rule; empty for the others."""
    if change.kind == "firewall_rule":
        return str(change.path[1][1])
    return ""


def number_of(change):
    """The number a router object is known by: a rule's number, a route's network."""
    if change.kind == "static_route":
        return str(change.fields["destination"])
    return str(change.number)


def delete_path(kind, scope, number, fields=None):
    """Where an object of the agent's is in the router's configuration, for a `delete`."""
    if kind == "firewall_rule":
        return ("firewall", ("name", scope), ("rule", number))
    if kind == "nat_rule":
        return ("service", "nat", ("rule", number))
    if kind == "port_forward":
        return ("port-forward", ("rule", number))
    route_kind = "route" if "next-hop" in (fields or {}) else "interface-route"
    return ("protocols", "static", (route_kind, number))


class Plan:
    """The push as it is to be made: what to send, what to delete, what is already right, and what holds it."""

    def __init__(self):
        self.changes = []       # the changes to send, in order; a replaced object's starts with its `delete`
        self.deletes = []       # the objects to delete: dicts with `kind`, `scope`, `number`, `path`, `feature`
        self.unchanged = []     # the objects the router has as the controller asks: `kind`, `scope`, `number`
        self.drift = []         # the objects that differ from what the agent wrote: `kind`, `scope`, `number`, ...
        self.refused = []       # what was not written or not deleted, with the reason
        self.replaced = []      # `kind`, `scope`, `number` of the objects that are written over


def _entry(kind, scope, number, **more):
    return {"kind": kind, "scope": scope, "number": number, **more}


def make(changes, current, record, ok_features, present=None, ctx=None):
    """The plan for `changes`, given the router's configuration `current` and the `record` (agent/edgeos_record.py).

    `ok_features` are the enabled features whose translation was not refused: only those are deleted from. `present`
    says which sections the controller's config had (`firewall`, `nat`, `routes`): a section it did not have says
    nothing about what is wanted, so nothing is deleted from it.
    """
    # Imported here: edgeos_apply needs asyncssh, which the translator and its tests do not.
    import edgeos_apply as apply_

    plan = Plan()
    record = record if record is not None else record_.Record()
    present = present if present is not None else {}
    objects = {record_.key(o["kind"], o["scope"], o["number"]): o for o in router_objects(current)}
    wanted = set()
    for change in changes:
        kind = kind_of(change)
        if kind is None:
            plan.changes.append(change)
            continue
        scope, number = scope_of(change), number_of(change)
        k = record_.key(kind, scope, number)
        wanted.add(k)
        here = objects.get(k)
        wrote = record.get(kind, scope, number)
        label = _entry(kind, scope, number, feature=change.feature, description=change.description)
        if here is None:
            plan.changes.append(change)
            continue
        if kind == "static_route" and not record.has(kind, scope, number):
            plan.refused.append({
                "feature": change.feature, "kind": "foreign", "number": number,
                "reason": f"the router has a static route to {number} that the agent did not write (the record of "
                          f"what it wrote does not have it), so it is not written over; delete it on the router, or "
                          f"leave the route to the router"})
            continue
        if same(here["fields"], change.fields):
            plan.unchanged.append(label)
            continue
        if wrote is not None and same(here["fields"], wrote):
            plan.replaced.append(label)                 # the controller changed it; the router has what was written
        else:
            plan.drift.append({**label, "change": "changed", "have": here["fields"], "want": change.fields,
                               "wrote": wrote,
                               "why": ("it is not what the agent wrote last" if wrote is not None
                                       else "the agent has no record of what it wrote")})
        replacement = [apply_.delete_command(delete_path(kind, scope, number, here["fields"]))] + change.commands
        plan.changes.append(type(change)(change.kind, change.path, change.fields, replacement, number=change.number,
                                         description=change.description, feature=change.feature))
    # What the agent wrote and the controller no longer asks for.
    for k, here in objects.items():
        kind = here["kind"]
        feature = FEATURE[kind]
        if k in wanted or feature not in ok_features or not present.get(SECTION[kind]):
            continue
        if kind == "static_route":
            if not record.has(kind, here["scope"], here["number"]):
                continue                                 # not the agent's: a route has no tag, only the record
        elif not own.owns(here["number"], here["description"], kind):
            continue
        wrote = record.get(kind, here["scope"], here["number"])
        label = _entry(kind, here["scope"], here["number"], feature=feature, description=here["description"])
        if wrote is not None and not same(here["fields"], wrote):
            plan.drift.append({**label, "change": "changed", "have": here["fields"], "want": None, "wrote": wrote,
                               "why": "it is not what the agent wrote last, and the controller no longer has it"})
            continue
        path = delete_path(kind, here["scope"], here["number"], here["fields"])
        try:
            guard.check(path, here["fields"], ctx)
        except guard.LockOut as exc:
            plan.refused.append({"feature": feature, "kind": "lock-out", "number": here["number"],
                                 "reason": f"{kind} {here['number']} is not deleted: {exc}"})
            continue
        plan.deletes.append({**label, "path": path, "fields": here["fields"]})
    return plan
