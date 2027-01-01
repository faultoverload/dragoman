"""Drift between the router's running configuration and the controller's view of it.

This is the read-only half of the drift check: the router's configuration is parsed again and
compared with the seed that was imported from it (edgeos_seed.py). Every difference is reported as
plain data: what changed, in which object, and which way.

Nothing here writes. The result is a list of differences and a verdict, and the caller decides what
to do with it. This backend never pushes anything, so the only thing a caller can do with the result
is show it.

A difference has:

  kind     "changed" (the value differs), "missing" (the running config has it, the seed does not),
           "extra" (the seed has it, the running config does not) or "removed" (the running config
           dropped it)
  path     where the difference is, as a list of steps ("networks", "eth1.20", "address")
  field    the name of the field that differs
  have     what the running configuration says now
  want     what the seed says

The seed is the router's own configuration from an earlier reading, so a difference means somebody
changed the router by hand (or the router changed itself, after a reboot it did not save).
"""

# The fields of each object that the drift check looks at. A field not in this list is not
# compared: the seed carries more than a difference report needs, and a field that is only ever
# written by the router's own defaults would report a difference on every reading.
FIELDS = {
    "network": ("name", "vlan", "description", "addresses", "disabled"),
    "interface": ("name", "type", "description", "addresses", "disabled", "mtu"),
    "dhcp_scope": ("pool", "subnet", "default_router", "dns_servers", "domain_name", "lease", "range"),
    "dhcp_mapping": ("name", "ip", "mac"),
    "dns": ("listen_on", "cache_size"),
    "static_route": ("destination", "next_hop", "interface"),
    "nat_rule": ("number", "type", "description", "outbound_interface", "source_address",
                 "destination_address", "source_port", "destination_port"),
    "port_forward": ("number", "description", "protocol", "original_port", "address", "port"),
    "firewall_ruleset": ("name", "description", "default_action", "enable_default_log"),
    "firewall_rule": ("number", "action", "description", "protocol", "log"),
    "wan": ("interface", "description", "mode", "addresses", "disabled"),
}


def _compare(kind, key, have, want, out):
    """The differences between one object now and the one in the seed."""
    for field in FIELDS.get(kind, ()):
        a, b = have.get(field), want.get(field)
        if a == b:
            continue
        out.append({
            "kind": "changed",
            "object": kind,
            "key": key,
            "field": field,
            "have": a,
            "want": b,
            "path": [kind, str(key), field],
        })


def _index(items, key="name"):
    """The items of a list, by their key, so two lists can be compared."""
    out = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        k = item.get(key)
        if k is not None:
            out[str(k)] = item
    return out


def _by_name(mapping):
    """A dict of records (the interfaces) as a list, so one comparison covers both."""
    return [{"name": name, **record} for name, record in (mapping or {}).items()]


def _records(seed, kind):
    """The records of one kind, as a list: the interfaces are a dict, the rest are lists."""
    if kind == "interfaces":
        return _by_name(seed.get("interfaces"))
    value = seed.get(kind)
    if isinstance(value, dict):
        return [value]      # the WAN and the DNS forwarders are one object each
    return value or []


def diff(running, seed):
    """The differences between the running configuration and the seed. Read-only.

    `running` is the seed built now (edgeos_seed.seed) and `seed` the one built earlier. The
    result is a list of differences; an empty list means the router runs what the controller thinks
    it runs.
    """
    out = []

    # The networks, the interfaces and the WAN.
    for kind, field, key in (("networks", "network", "name"),
                             ("interfaces", "interface", "name"),
                             ("wan", "wan", "interface")):
        have = _index(_records(running, kind), key)
        want = _index(_records(seed, kind), key)
        for name in sorted(set(have) | set(want)):
            if name not in want:
                out.append({"kind": "extra", "object": field, "key": name,
                            "field": None, "have": have[name], "want": None,
                            "path": [kind, name]})
            elif name not in have:
                out.append({"kind": "missing", "object": field, "key": name,
                            "field": None, "have": None, "want": want[name],
                            "path": [kind, name]})
            else:
                _compare(field, name, have[name], want[name], out)

    # The DHCP scopes and their static mappings.
    scopes_have = _index(running.get("dhcp"), "pool")
    scopes_want = _index(seed.get("dhcp"), "pool")
    for pool in sorted(set(scopes_have) | set(scopes_want)):
        if pool not in scopes_want:
            out.append({"kind": "extra", "object": "dhcp_scope", "key": pool, "field": None,
                        "have": scopes_have[pool], "want": None, "path": ["dhcp", pool]})
        elif pool not in scopes_have:
            out.append({"kind": "missing", "object": "dhcp_scope", "key": pool, "field": None,
                        "have": None, "want": scopes_want[pool], "path": ["dhcp", pool]})
        else:
            _compare("dhcp_scope", pool, scopes_have[pool], scopes_want[pool], out)
            maps_have = _index(scopes_have[pool].get("static_mappings"))
            maps_want = _index(scopes_want[pool].get("static_mappings"))
            for name in sorted(set(maps_have) | set(maps_want)):
                if name not in maps_want:
                    out.append({"kind": "extra", "object": "dhcp_mapping", "key": name, "field": None,
                                "have": maps_have[name], "want": None, "path": ["dhcp", pool, name]})
                elif name not in maps_have:
                    out.append({"kind": "missing", "object": "dhcp_mapping", "key": name, "field": None,
                                "have": None, "want": maps_want[name], "path": ["dhcp", pool, name]})
                else:
                    _compare("dhcp_mapping", name, maps_have[name], maps_want[name], out)

    # The DNS forwarders.
    dns_have, dns_want = running.get("dns"), seed.get("dns")
    if dns_have is None and dns_want is not None:
        out.append({"kind": "missing", "object": "dns", "key": "dns", "field": None,
                    "have": None, "want": dns_want, "path": ["dns"]})
    elif dns_have is not None and dns_want is None:
        out.append({"kind": "extra", "object": "dns", "key": "dns", "field": None,
                    "have": dns_have, "want": None, "path": ["dns"]})
    elif dns_have is not None and dns_want is not None:
        _compare("dns", "dns", dns_have, dns_want, out)

    # The static routes, the NAT rules and the port forwards: lists, compared by their number.
    for kind, field, key in (("static_routes", "static_route", "destination"),
                             ("nat", "nat_rule", "number"),
                             ("port_forwards", "port_forward", "number")):
        have = _index(_rules(running.get(kind)), key)
        want = _index(_rules(seed.get(kind)), key)
        for name in sorted(set(have) | set(want)):
            if name not in want:
                out.append({"kind": "extra", "object": field, "key": name, "field": None,
                            "have": have[name], "want": None, "path": [kind, name]})
            elif name not in have:
                out.append({"kind": "missing", "object": field, "key": name, "field": None,
                            "have": None, "want": want[name], "path": [kind, name]})
            else:
                _compare(field, name, have[name], want[name], out)

    # The firewall: the rulesets, and the rules in each of them.
    fw_have = running.get("firewall") or {}
    fw_want = seed.get("firewall") or {}
    sets_have = _index(fw_have.get("rulesets"))
    sets_want = _index(fw_want.get("rulesets"))
    for name in sorted(set(sets_have) | set(sets_want)):
        if name not in sets_want:
            out.append({"kind": "extra", "object": "firewall_ruleset", "key": name, "field": None,
                        "have": sets_have[name], "want": None, "path": ["firewall", name]})
        elif name not in sets_have:
            out.append({"kind": "missing", "object": "firewall_ruleset", "key": name, "field": None,
                        "have": None, "want": sets_want[name], "path": ["firewall", name]})
        else:
            _compare("firewall_ruleset", name, sets_have[name], sets_want[name], out)
            rules_have = _index(sets_have[name].get("rules"), "number")
            rules_want = _index(sets_want[name].get("rules"), "number")
            for number in sorted(set(rules_have) | set(rules_want)):
                if number not in rules_want:
                    out.append({"kind": "extra", "object": "firewall_rule", "key": number,
                                "field": None, "have": rules_have[number], "want": None,
                                "path": ["firewall", name, number]})
                elif number not in rules_have:
                    out.append({"kind": "missing", "object": "firewall_rule", "key": number,
                                "field": None, "have": None, "want": rules_want[number],
                                "path": ["firewall", name, number]})
                else:
                    _compare("firewall_rule", number, rules_have[number], rules_want[number], out)

    return out


def _rules(value):
    """The rules of a list that may be a list of rules or a wrapper with a "rules" key."""
    if isinstance(value, dict):
        return value.get("rules") or []
    return value or []


def summary(differences):
    """A short line about the differences, for the log: what changed and how many."""
    if not differences:
        return "no drift: the router runs what the controller's view says"
    counts = {}
    for difference in differences:
        counts[difference["kind"]] = counts.get(difference["kind"], 0) + 1
    parts = [f"{count} {kind}" for kind, count in sorted(counts.items())]
    return f"drift: {', '.join(parts)}"


def report(running, seed):
    """The whole drift report: the differences, a summary and the verdict.

    The verdict is "in sync" when there is no difference, and "drifted" otherwise. There is no
    third answer: this backend never repairs anything, so there is nothing to repair to.
    """
    differences = diff(running, seed)
    return {
        "read_only": True,
        "repaired": False,
        # The count of things that were repaired, which is always zero: this backend never repairs
        # anything. It is here so a caller can check the number rather than trust the flag.
        "repaired_count": 0,
        "differences": differences,
        "count": len(differences),
        "summary": summary(differences),
        "in_sync": not differences,
    }
