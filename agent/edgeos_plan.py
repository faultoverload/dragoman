"""What a push does to the objects the agent owns: write, replace, leave alone, delete, or hold.

The translator (agent/edgeos_translate.py) says what the controller's config asks for. This module compares that with
what is on the router (the seed of its configuration) and with what the agent last wrote (agent/edgeos_record.py), and
says what the push has to do about each object the agent owns. Today those are the static routes; the kinds are in
tables (KINDS, FEATURE, SECTION), so a feature that is added later adds its own rows.

For one object, the router has one of four things:

  * **nothing**: the push writes it.
  * **what the controller asks for**: nothing to do, and nothing is sent for it.
  * **what the agent wrote last, and the controller has changed it**: the push replaces it (the old object is deleted
    and the new one set, in the same commit, so a field the controller dropped is gone too).
  * **something else**: somebody changed it by hand (or the agent has no record of what it wrote, and cannot say it
    did not): that is drift, and the push is held until the operator decides (`EDGEOS_OVERRIDE=1`).

An object of the agent's that the controller no longer has is deleted, if the router still has what the agent wrote.
Ownership is the record for a static route, which has no description to put a tag in: a route on the router that the
record does not have is the router's own and is never written, replaced or deleted. A route is one network and one next
hop (`198.19.0.0/24 10.0.1.2`): a network with a main and a backup hop is two routes, and deleting one takes out only
that hop. (An object that has a tag and a
number range, as a firewall rule will, is owned by those: agent/edgeos_own.py.)

A feature that was refused is not deleted from: its translation is empty, which says nothing about what the controller
wants. The same for a section the controller's config does not have at all.
"""

import edgeos_guard as guard
import edgeos_record as record_

# The kind the router's objects have, by the kind of the translator's change.
KINDS = {"static_route": "static_route"}
# The feature each kind belongs to, and the section of the controller's config that says what is wanted of it.
FEATURE = {"static_route": "static_routes"}
SECTION = {"static_route": "routes"}


# --- the router's objects, in the translator's shape -------------------------------------------------------------

def _text(value):
    """A value as the router prints it: text, nothing for none/empty/false."""
    if value is None or value is False or value == "":
        return None
    return str(value)


def route_number(destination, next_hop=None, interface=None, blackhole=False):
    """What a static route is known by: its network and where it goes (`198.19.0.0/24 10.0.1.2`).

    A network can have several next hops, so the network alone does not say which route is meant. A blackhole and a
    route through an interface (the agent writes neither, but the router may have them) are known the same way, so they
    are objects of the router's and are seen as somebody else's.
    """
    if blackhole:
        return f"{destination} blackhole"
    if next_hop:
        return f"{destination} {next_hop}"
    return f"{destination} dev {interface}"


def router_objects(current):
    """The objects of the kinds above on the router, as dicts of `kind`, `scope`, `number`, `description`, `fields`.

    The fields are the ones the translator renders and in its shape, so an object the agent wrote reads back equal to
    what the translator asked for. Every static route is here, a blackhole and a route through an interface too: the
    agent does not write them, and it has to know they are there.
    """
    out = []
    for route in (current or {}).get("static_routes") or []:
        if not route.get("destination"):
            continue
        fields = {"destination": route["destination"]}
        if route.get("blackhole"):
            fields["blackhole"] = "true"
        if route.get("next_hop"):
            fields["next-hop"] = route["next_hop"]
        if route.get("interface"):
            fields["interface"] = route["interface"]
        if route.get("distance") is not None:
            fields["distance"] = str(route["distance"])
        number = route_number(route["destination"], route.get("next_hop"), route.get("interface"),
                              bool(route.get("blackhole")))
        out.append({"kind": "static_route", "scope": "", "number": number, "description": None, "fields": fields})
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
    """The rule set an object is in, for the kinds that have one; empty for the others."""
    return ""


def number_of(change):
    """The number a router object is known by: a route's network and next hop."""
    return route_number(change.fields["destination"], change.fields.get("next-hop"), change.fields.get("interface"))


def delete_path(kind, scope, number, fields=None):
    """Where an object of the agent's is in the router's configuration, for a `delete`.

    It is the one next hop of the route and not the route: a network's other hops (the agent's backup, or one made by
    hand) stay.
    """
    fields = fields or {}
    destination = fields.get("destination") or str(number).split(" ")[0]
    hop = fields.get("next-hop") or (str(number).split(" ")[1] if " " in str(number) else None)
    if not hop:
        raise ValueError(f"the route {number} has no next hop to delete: the agent deletes only what it wrote")
    return ("protocols", "static", ("route", destination), ("next-hop", hop))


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
            other = [o for o in objects.values()
                     if o["fields"].get("destination") == change.fields["destination"]
                     and o["fields"].get("blackhole") and not record.has(o["kind"], o["scope"], o["number"])]
            if other:
                plan.refused.append({
                    "feature": change.feature, "kind": "foreign", "number": number,
                    "reason": f"the router has a blackhole route to {change.fields['destination']} that the agent did "
                              f"not write, and a next hop beside it would be an undefined mix: it is not written "
                              f"over; delete the blackhole on the router, or leave the route to the router"})
                continue
            plan.changes.append(change)
            continue
        if not record.has(kind, scope, number):
            plan.refused.append({
                "feature": change.feature, "kind": "foreign", "number": number,
                "reason": f"the router has the static route {number} that the agent did not write (the record of "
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
        if not record.has(kind, here["scope"], here["number"]):
            continue                                     # not the agent's: a route has no tag, only the record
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
    _whole_route_when_last_hop(plan, objects, wanted, record)
    return plan


def _whole_route_when_last_hop(plan, objects, wanted, record):
    """Delete the whole route when the hop to delete is the last thing the route has.

    EdgeOS refuses a commit that leaves a route with neither a next hop nor a blackhole ("Must add either a next-hop or
    blackhole for route ..."), so the last hop is deleted by deleting the route. A route that keeps a hop (the agent's
    other hop, one made by hand, or the one this push writes) loses only the hop it was told to lose.
    """
    for item in plan.deletes:
        if item["kind"] != "static_route":
            continue
        destination = item["fields"].get("destination")
        gone = {record_.key(d["kind"], d["scope"], d["number"]) for d in plan.deletes
                if d["kind"] == "static_route" and d["fields"].get("destination") == destination}
        keeps = {k for k, o in objects.items()
                 if o["kind"] == "static_route" and o["fields"].get("destination") == destination
                 and (o["fields"].get("next-hop") or o["fields"].get("blackhole"))} - gone
        keeps |= {k for k in wanted if k.split("|")[-1].split(" ")[0] == destination}
        if not keeps:
            item["path"] = ("protocols", "static", ("route", destination))
