"""The EdgeRouter write path's feature flags, and the list of what the EdgeOS cannot do.

Two things live here, and both are read by the translator before it renders anything:

  * **The feature flags.** Each thing the agent could push to the router sits behind its own flag, and
    **every flag is off by default**. The operator turns one on at a time, and a flag that is off means the
    feature is neither pushed nor even claimed: the translator says so instead of quietly leaving the
    router's own setting alone. The flags are read from the environment as `EDGEOS_FEATURE_<NAME>=1`.

  * **The unsupported list.** The things a UniFi gateway offers and EdgeOS cannot express. These are
    refused, always, with the reason: never a silent no-op. The reasons are the hardware's and the
    operating system's, and each one names what was measured (docs/edgeos.md, "The capability matrix").

The reason strings are the ones the controller's operator sees, so they say what is wrong and not what
the agent should do about it.
"""

# The features the agent can push, in the order the operator should turn them on: the ones that change the
# least about the router's behaviour first, and the ones that can cut the network off last.
#
#   name          the environment variable is EDGEOS_FEATURE_<NAME>, and the value is "1" to turn it on.
#   risk          how bad a mistake is: "low" (a route or a DNS entry), "medium" (a firewall rule, a DHCP
#                 scope), "high" (the WAN, the management access, the NAT).
#
# The environment variable of each feature is named twice on purpose: once here, where the flags are
# described, and once in `enabled()` below, where they are read. Naming them in the code is what lets
# the settings check (tests/test_settings.py) see that every variable the code reads is a setting of
# the agent, and that every setting of the agent is read by the code.
FEATURES = {
    "networks": {
        "env": "EDGEOS_FEATURE_NETWORKS",
        "what": "the networks and the VLANs (interfaces ethernet N vif M)",
        "risk": "high",
    },
    "dhcp": {
        "env": "EDGEOS_FEATURE_DHCP",
        "what": "the DHCP scopes and their static mappings",
        "risk": "medium",
    },
    "dns": {
        "env": "EDGEOS_FEATURE_DNS",
        "what": "the DNS forwarding (the forwarders the router listens to)",
        "risk": "low",
    },
    "wan": {
        "env": "EDGEOS_FEATURE_WAN",
        "what": "the WAN interface's addressing",
        "risk": "high",
    },
    "port_forwards": {
        "env": "EDGEOS_FEATURE_PORT_FORWARDS",
        "what": "the port forwarding rules",
        "risk": "medium",
    },
    "static_routes": {
        "env": "EDGEOS_FEATURE_STATIC_ROUTES",
        "what": "the static routes",
        "risk": "low",
    },
    "nat": {
        "env": "EDGEOS_FEATURE_NAT",
        "what": "the NAT rules (the masquerade for the WAN)",
        "risk": "high",
    },
    "firewall": {
        "env": "EDGEOS_FEATURE_FIREWALL",
        "what": "the firewall policy, as the WAN_IN and WAN_LOCAL rule sets",
        "risk": "medium",
    },
}

# The names of the features, in the order above. The order is the order the operator turns them on.
FEATURE_NAMES = tuple(FEATURES)

# The feature that must be on before anything is pushed at all. Without it the agent only reads.
APPLY_FEATURE = "EDGEOS_APPLY"

# The override: the agent writes its own value back over a change somebody made by hand.
OVERRIDE_FEATURE = "EDGEOS_OVERRIDE"


def enabled(env):
    """The names of the features that are on in `env` (a mapping, e.g. os.environ).

    A feature is on when its own environment variable is "1". Nothing else turns a feature on: the
    default is off for every one of them, and there is no "all" switch that turns them all on at once.
    The operator turns them on one at a time, which is the only safe way on a device that is the
    network's only router.
    """
    on = []
    if str(env.get("EDGEOS_FEATURE_NETWORKS", "")).strip() == "1":
        on.append("networks")
    if str(env.get("EDGEOS_FEATURE_DHCP", "")).strip() == "1":
        on.append("dhcp")
    if str(env.get("EDGEOS_FEATURE_DNS", "")).strip() == "1":
        on.append("dns")
    if str(env.get("EDGEOS_FEATURE_WAN", "")).strip() == "1":
        on.append("wan")
    if str(env.get("EDGEOS_FEATURE_PORT_FORWARDS", "")).strip() == "1":
        on.append("port_forwards")
    if str(env.get("EDGEOS_FEATURE_STATIC_ROUTES", "")).strip() == "1":
        on.append("static_routes")
    if str(env.get("EDGEOS_FEATURE_NAT", "")).strip() == "1":
        on.append("nat")
    if str(env.get("EDGEOS_FEATURE_FIREWALL", "")).strip() == "1":
        on.append("firewall")
    return tuple(name for name in FEATURE_NAMES if name in on)


def disabled(env):
    """The names of the features that are off in `env`."""
    on = set(enabled(env))
    return tuple(name for name in FEATURE_NAMES if name not in on)


def apply_enabled(env):
    """Whether the agent may push anything at all.

    Two conditions, both needed: the master switch `EDGEOS_APPLY=1` and at least one feature flag on.
    With the master switch off the agent reads and nothing else, whatever the feature flags say.
    """
    return str(env.get("EDGEOS_APPLY", "")).strip() == "1" and bool(enabled(env))


def override_enabled(env):
    """Whether the agent may write over a change somebody made by hand to an object it owns."""
    return str(env.get("EDGEOS_OVERRIDE", "")).strip() == "1"


def state(env):
    """The flags as plain data: what is on, what is off, and whether the push is armed.

    This is what the agent's log line and the tests read. The whole state is here, so a test can check
    that every feature is off by default without knowing the environment's shape.
    """
    return {
        "apply": apply_enabled(env),
        "enabled": list(enabled(env)),
        "disabled": list(disabled(env)),
        "features": {name: {
            "on": name in enabled(env),
            "env": FEATURES[name]["env"],
            "what": FEATURES[name]["what"],
            "risk": FEATURES[name]["risk"],
        } for name in FEATURE_NAMES},
    }


# --- what EdgeOS cannot do ------------------------------------------------------------------------------------

# The features a UniFi gateway offers and this EdgeRouter cannot express. The agent refuses them, with
# the reason, and says so in the push's report. The reasons are the hardware's and the operating
# system's, not the agent's own: "unsupported by hardware/OS".
#
# Each entry: the feature as the controller names it, the reason, and the evidence (what was measured).
UNSUPPORTED = {
    "dpi": {
        "what": "traffic identification (Deep Packet Inspection)",
        "reason": "unsupported by hardware/OS: EdgeOS's Traffic Analysis module is disabled on this router, and the "
                  "EdgeRouter Lite's 2 x MIPS64 CPU cannot identify traffic the way a UniFi gateway does",
        "evidence": "`show ubnt offload` -> `dpi: disabled`, module version 1.564 (docs/edgeos.md)",
    },
    "ips": {
        "what": "intrusion prevention (IPS/IDS)",
        "reason": "unsupported by hardware/OS: EdgeOS has no IPS or IDS subsystem at all",
        "evidence": "no such subsystem appears in `show configuration` or `show ubnt offload`",
    },
    "zone_firewall": {
        "what": "zone-based firewall objects",
        "reason": "unsupported by hardware/OS: EdgeOS has the EdgeOS rule sets (WAN_IN, WAN_LOCAL) and not UniFi's "
                  "zones; a zone object has no EdgeOS counterpart to be written to",
        "evidence": "`show configuration` -> `firewall { name WAN_IN { ... } name WAN_LOCAL { ... } }`",
    },
    "teleport": {
        "what": "Teleport / Site Magic",
        "reason": "unsupported by hardware/OS: Teleport is a UniFi cloud feature and EdgeOS has no counterpart to it",
        "evidence": "no such section exists in the router's configuration",
    },
    "per_client_qos": {
        "what": "per-client quality of service (a rate limit or a priority per client)",
        "reason": "unsupported by hardware/OS: EdgeOS has traffic-control policies (a queue tree) and no per-client "
                  "rate limit the agent can point at a MAC address; the controller's per-client QoS has nothing to "
                  "be written to",
        "evidence": "the router's configuration has `traffic-control` only as an optimised-queue block",
    },
    "gateway_dhcp": {
        "what": "the gateway's own DHCP server managed by the controller",
        "reason": "unsupported by hardware/OS as the controller means it: EdgeOS runs its own DHCP server "
                  "(`service dhcp-server`), and the controller cannot own that server's own state (its leases and "
                  "its static mappings live in the router's configuration, not in the controller's)",
        "evidence": "`show configuration` -> `service { dhcp-server { ... } }`",
    },
    "speedtest": {
        "what": "the speed test",
        "reason": "unsupported by hardware/OS: the EdgeRouter has no speed-test command",
        "evidence": "no such command appears in the captures of 2026-12-24",
    },
    "temperature": {
        "what": "the temperature reading",
        "reason": "unsupported by hardware/OS: this device has no thermal sensor",
        "evidence": "`cat /sys/class/thermal/thermal_zone0/temp` -> no such file",
    },
    "poe": {
        "what": "port PoE",
        "reason": "unsupported by hardware/OS: the EdgeRouter Lite's three ports are copper and have no PoE",
        "evidence": "`show interfaces` -> three copper ports, no PoE",
    },
}


def unsupported_report():
    """The unsupported list as plain data, for the push's report and for the tests."""
    return {name: {"what": entry["what"], "reason": entry["reason"], "evidence": entry["evidence"]}
            for name, entry in UNSUPPORTED.items()}


def refuse(name):
    """The refusal message for an unsupported feature.

    The message says what is refused and why, and it says "unsupported by hardware/OS", so the operator
    reading the agent's log can tell a refusal by the device from a refusal by the agent.
    """
    entry = UNSUPPORTED.get(name)
    if entry is None:
        raise KeyError(name)
    return f"{entry['what']}: {entry['reason']}"
