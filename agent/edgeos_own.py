"""What the controller owns on the router, and what it must never touch.

The controller does not own the router's configuration. It owns a small part of it: the objects it
created itself, and nothing else. This module is the rule that says which objects those are, and the
checks that keep the agent to them.

The ownership marks are two, and they are the ones the design needs:

  * **A number.** Every rule the agent creates is numbered from 5000 up (`OWNED_FROM`). The router's own
    rules are numbered 1, 2, 3 and so on, so a number of 5000 or more is the agent's and nothing else
    is. The number is not a hint: a rule below 5000 is never written, changed or deleted, whatever its
    description says.
  * **A description.** Every object the agent creates carries the description prefix `dragoman:`
    (`TAG`). The description is what a human reads in the router's own GUI, so it says who put the rule
    there.

Both marks are needed, and they are used together:

  * An object is **owned** when its number is in the agent's range *and* its description carries the
    tag. Either mark alone is not enough: a hand-made rule numbered 5000 (a rule an admin wrote with a
    high number by hand) is not the agent's, because it carries no tag; and a rule the admin copied out
    of the agent's work and retagged no longer carries the tag, so it is not the agent's either.
  * An object is **foreign** when it is anything else: the router's own rules, anything an admin wrote,
    anything the agent cannot prove is its own. The agent never writes a foreign object and never
    deletes one.

**Drift.** A change somebody made by hand to an object the agent owns is drift: the object the agent
wrote is not the object that is there now. The agent does not silently write over it. The push stops
and says so, and the operator decides: either the agent's value is written back, or the hand-made value is
adopted and the agent's record is changed to match. Only an explicit override (`OVERRIDE=1`) lets the
agent write over a drifted object, and the override is recorded in the push's report.

The first run is a read-only seed (agent/edgeos_seed.py): the router's own objects are imported into the
controller's view and are all marked as the router's. Nothing is pushed until the operator turns a
feature flag on.
"""

import re

# The numbers the agent's own objects carry. The router's own rules are numbered from 1.
OWNED_FROM = 5000
# The description prefix the agent's own objects carry.
TAG = "dragoman:"
# The words that go with the tag, so the description says what the rule is and not only who wrote it.
DESCRIPTION = TAG + " %s"

# The rule numbers the agent may write: from OWNED_FROM up. There is no upper bound the agent needs, but
# EdgeOS's own rule numbers are 1..9999, so the agent's range ends before that.
OWNED_TO = 9999


class NotOwned(ValueError):
    """An object that is not the agent's own, which the agent may not write or delete."""


class Drift(ValueError):
    """An object the agent owns was changed by hand, and the push is held until the operator decides."""


def _number(name):
    """The number of a rule name, or None when the name is not a number."""
    try:
        return int(str(name).strip())
    except (TypeError, ValueError):
        return None


def in_range(name):
    """Whether a rule number is in the agent's range."""
    number = _number(name)
    return number is not None and OWNED_FROM <= number <= OWNED_TO


def tagged(description):
    """Whether a description carries the agent's tag."""
    return bool(description) and str(description).strip().startswith(TAG)


# The kinds of object that are **numbered**: a firewall rule, a NAT rule, a port-forward rule. Their
# number is the agent's own, and it is in the agent's range. These are the objects the number rule is
# about.
NUMBERED_KINDS = ("firewall_rule", "nat_rule", "port_forward")

# The kinds of object that are **named**: a network (its VLAN id), a DHCP scope, a static mapping, a
# static route. Their number is the router's own (a VLAN id, the agent's index) and says nothing about
# ownership: the tag in the description is what owns them.
NAMED_KINDS = ("network", "dhcp_scope", "dhcp_mapping", "static_route", "dns")


def owns(number, description, kind=None):
    """Whether an object is the agent's own.

    A **numbered** object (a firewall rule, a NAT rule, a port-forward rule) is the agent's own when
    its number is in the agent's range *and* its description carries the tag. Either mark alone is not
    enough: a hand-made rule numbered 5000 (an admin wrote a rule with a high number by hand) is not
    the agent's, because it carries no tag; and a rule the admin copied out of the agent's work and
    retagged no longer carries the tag, so it is not the agent's either.

    A **named** object (a network, a DHCP scope, a static mapping, a static route) has a number of its
    own that is not the agent's: a VLAN's number is its VLAN id (20), a route's is an index. The tag in
    the description is what owns it: the agent writes `dragoman: Personal` and the router's own
    descriptions have no tag.

    `kind` says which kind of object this is. When it is not given, the number decides: a number in the
    agent's range means a numbered object, and anything else means a named one.
    """
    if kind in NAMED_KINDS:
        return tagged(description)
    if kind in NUMBERED_KINDS:
        return in_range(number) and tagged(description)
    # No kind: a number means a numbered object (and it has to be in the range), a name means a named
    # object (and the tag has to be there).
    if _number(number) is None:
        return tagged(description)
    return in_range(number) and tagged(description)


def describe(text):
    """The description an agent-made object carries: the tag and what the object is."""
    return DESCRIPTION % str(text).strip()


def foreign(number, description, kind=None):
    """Why an object is not the agent's, or None when it is the agent's.

    The reason names which mark is missing, so the report says "not tagged" or "numbered 12" rather than
    only "foreign".
    """
    if owns(number, description, kind):
        return None
    if kind in NAMED_KINDS or (kind is None and _number(number) is None):
        # A named object: the tag in the description is what owns it.
        return f"its description carries no {TAG!r} tag"
    if not in_range(number):
        return f"numbered {number}, below the agent's range ({OWNED_FROM} and up)"
    if not tagged(description):
        return f"numbered {number} but its description carries no {TAG!r} tag"
    return "not the agent's own"


# --- the objects the agent may write -----------------------------------------------------------------------

# The kinds of object the agent owns, and where each one lives in the router's configuration. The paths
# are the ones the seed reads (agent/edgeos_seed.py), so what the agent writes and what it reads are the
# same places.
#
# The path is a tuple of steps: a keyword, or a (keyword, name) pair for a block with a name of its own.
OWNED_PATHS = {
    "firewall_rule": (("firewall", "name"), ("rule", None)),
    "nat_rule": (("service", "nat"), ("rule", None)),
    "port_forward": (("port-forward",), ("rule", None)),
}


# --- drift ----------------------------------------------------------------------------------------------------

def drift(items, wanted):
    """The differences between the agent's own objects and what it wants them to be.

    `items` is the list of the agent's own objects as they are on the router now: a list of dicts with
    `kind`, `number`, `description` and `fields` (a dict of the field -> value). `wanted` is the same
    shape: what the agent wants them to be.

    The result is a list of differences: each one says what changed, what it is now and what it should
    be. An object that is missing from the router is a difference too ("missing"), and an object on the
    router that the agent does not want is one the agent would delete.

    Only the agent's own objects are looked at: a foreign object is never in `items`, because the
    agent's own reading of the router filters them out first (owned_objects()).
    """
    now = {(item["kind"], str(item["number"])): item for item in items}
    want = {(item["kind"], str(item["number"])): item for item in wanted}
    out = []
    for key in sorted(set(now) | set(want)):
        kind, number = key
        here = now.get(key)
        there = want.get(key)
        if here is None:
            out.append({"kind": kind, "number": number, "change": "missing",
                        "have": None, "want": there.get("fields", {})})
            continue
        if there is None:
            out.append({"kind": kind, "number": number, "change": "extra",
                        "have": here.get("fields", {}), "want": None})
            continue
        have = here.get("fields") or {}
        fields = there.get("fields") or {}
        changed = {f: (have.get(f), fields[f]) for f in sorted(set(have) | set(fields))
                   if have.get(f) != fields.get(f)}
        if changed:
            out.append({"kind": kind, "number": number, "change": "changed",
                        "fields": changed, "have": have, "want": fields})
    return out


def has_drift(differences):
    """Whether the differences hold anything that blocks a push."""
    return bool(differences)


def owned_objects(objects):
    """The objects of `objects` that the agent owns, and the ones it does not.

    `objects` is a list of dicts with `kind`, `number` and `description`. The result is
    (owned, foreign): two lists of the same dicts. The foreign ones are never written.
    """
    owned, foreign_ = [], []
    for item in objects:
        if owns(item.get("number"), item.get("description"), item.get("kind")):
            owned.append(item)
        else:
            foreign_.append(item)
    return owned, foreign_


def check_writable(item):
    """Raise NotOwned unless the object is the agent's own.

    The check is on the object itself: its kind, its number and its description. A rule the agent made
    and the operator retagged no longer passes, and the agent leaves it alone.
    """
    reason = foreign(item.get("number"), item.get("description"), item.get("kind"))
    if reason is not None:
        raise NotOwned(f"not the agent's own ({reason}): {item.get('kind')} {item.get('number')}")
    return item


def check_drift(differences, override=False):
    """Raise Drift when the agent's own objects were changed by hand, unless the operator overrides.

    Only a **changed** difference holds the push: an object the agent owns whose fields are not
    what the agent wants them to be, which is what somebody changing the router by hand looks
    like. A **missing** object is not a hand-made change — it is an object that is not on the
    router yet, which is what the first push always looks like — and an **extra** one is an object
    of the agent's own that the controller no longer asks for, which the push would delete. Neither
    is drift, and holding the push on either would make the first push impossible.

    The override is explicit: `EDGEOS_OVERRIDE=1`. It is recorded in the push's report, so the log says
    that a hand-made change was overwritten and not that there was none.
    """
    if override:
        return False
    changed = [difference for difference in (differences or []) if difference.get("change") == "changed"]
    if not changed:
        return False
    first = changed[0]
    raise Drift(
        f"{len(changed)} object(s) the agent owns were changed by hand and the push is held: "
        f"{first['kind']} {first['number']} ({first['change']}). "
        f"Set EDGEOS_OVERRIDE=1 to write the agent's own value back over the hand-made change, "
        f"or adopt the hand-made value in the controller."
    )


# The description of an object the agent did not make, when it is worth saying why it was left alone.
def refusal(item):
    """The reason an object was left alone, in one line."""
    return (f"{item.get('kind')} {item.get('number')}: "
            f"{foreign(item.get('number'), item.get('description'), item.get('kind'))}")


# The rule numbers the agent would use for objects that have no number of their own. The port-forward
# rules and the DHCP scopes have names instead of numbers; the agent gives them a number in its own
# range so the same ownership rule applies to them.
def number_for(kind, index):
    """The number the agent gives to an object of `kind` at position `index` (from 0).

    The numbers are in the agent's range, so the ownership rule holds for them as it does for the
    numbered objects.
    """
    offsets = {"firewall_rule": 0, "nat_rule": 100, "port_forward": 200}
    number = OWNED_FROM + offsets.get(kind, 0) + index
    if number > OWNED_TO:
        raise ValueError(f"no free number for {kind} #{index}: the agent's range ends at {OWNED_TO}")
    return str(number)


# The number a rule's own name gives, when it has one.
def number_of(name):
    """The number of a rule name, or None."""
    return _number(name)


# A description that carries the tag, for the tests and for the report.
def is_tagged(description):
    """Whether a description carries the tag."""
    return tagged(description)


# A rule that would take a number from the agent's range without the tag is not the agent's: the
# pattern a hand-made rule with a high number has.
HIGH_NUMBER = re.compile(r"^\s*(?:%s)" % re.escape(TAG))
