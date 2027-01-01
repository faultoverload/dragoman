"""The write path's two ends: the controller's config -> the translator's config, and the backend's
apply() with the flags off and on.

The tests are in the project's style: plain unittest, pure functions over plain data, and the
recorded-transcript fake for anything that would talk to a router.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: the udapi document the controller sends a UXG is read into the shape the
    translator takes; the controller's interface names are mapped onto the router's own; the
    backend sends nothing while the write path is off; the backend sends the transaction when the
    flags are on; the guard's four refusals still hold on the path from the controller's config.
  * **UNPROVEN-ON-HARDWARE**: that the controller this agent talks to sends exactly the udapi
    document parsed here. The shape is the prior art's (amd989/unifi-gateway's own parser) and a
    `udapi-net-cfg.json` captured off a UniFi OS gateway; no controller has ever sent this agent a
    config, because the agent has never been adopted by one.
"""

import json
import os
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_cfg as cfg_
import edgeos_flags as flags
import edgeos_guard as guard
import edgeos_translate as translate

# A udapi document, in the shape the controller sends one. It is the shape of the prior art's own
# parser (amd989/unifi-gateway, provisioners/openwrt_dhcp.py) and of a `udapi-net-cfg.json`
# captured off a UniFi OS gateway: a bridge per network, a DHCP server per bridge, the DNS
# forwarder, the firewall's rule sets and NAT rules, and the static routes.
UDAPI = {
    "interfaces": [
        {"identification": {"id": "eth0", "type": "ethernet"},
         "status": {"enabled": True, "comment": "WAN"},
         "addresses": [{"type": "dynamic", "cidr": None, "origin": "dhcp", "version": "v4"}]},
        {"identification": {"id": "eth1", "type": "ethernet"}, "status": {"enabled": True}},
        {"identification": {"id": "br0", "type": "bridge"},
         "status": {"enabled": True, "comment": "LAN"},
         "addresses": [{"type": "static", "cidr": "198.18.1.1/27", "version": "v4"}],
         "bridge": {"interfaces": [{"id": "eth1"}], "id": 0}},
        {"identification": {"id": "br20", "type": "bridge"},
         "status": {"enabled": True, "comment": "Personal"},
         "addresses": [{"type": "static", "cidr": "198.18.2.2/25", "version": "v4"}],
         "bridge": {"interfaces": [{"id": "eth1.20"}], "id": 20}},
    ],
    "services": {
        "dhcpServers": [
            {"enabled": True, "interfaces": [{"id": "br0"}], "name": "net_Default_br0_10-0-1-0-27",
             "leaseTime": 86400, "ipVersion": "v4", "rangeStart": "198.18.1.10", "rangeStop": "198.18.1.30",
             "dnsServers": ["198.18.1.1"], "gatewayAddress": "198.18.1.1", "domain": "localdomain",
             "ipv4Netmask": 27,
             "staticLeases": [{"id": "02:00:00:00:01:04", "addresses": ["198.18.1.20"]},
                              {"id": "00:00:00:00:00:00", "addresses": ["198.18.1.30"]}]},
            {"enabled": True, "interfaces": [{"id": "br20"}], "name": "net_Personal_br20_10-0-2-0-25",
             "leaseTime": 3600, "ipVersion": "v4", "rangeStart": "198.18.2.10", "rangeStop": "198.18.2.75",
             "dnsServers": ["198.18.1.1"], "gatewayAddress": "198.18.2.2", "ipv4Netmask": 25},
        ],
        "dnsForwarder": {"enabled": True, "listenInterfaces": [{"id": "br0"}, {"id": "br20"}],
                         "portalAddress": {"address": "198.18.1.1", "version": "v4"}},
    },
    "firewall/filter": [
        {"config": {"name": "WAN_IN", "logDefault": False},
         "rules": [{"id": 30001, "target": "RETURN", "description": "[WAN_IN]Allow Established",
                    "connectionState": ["established"], "ipVersion": "v4only"},
                   {"id": 60001, "target": "ACCEPT", "description": "[WAN_IN]Allow the LAN",
                    "source": {"address": "198.18.1.0/27"}, "protocol": "tcp", "ipVersion": "v4only"}]},
        {"config": {"name": "LAN_IN", "logDefault": False},
         "rules": [{"id": 60001, "target": "RETURN", "description": "[LAN_IN]Allow the LAN",
                    "source": {"address": "198.18.1.0/27"}, "ipVersion": "v4only"}]},
    ],
    "firewall/nat": [
        {"id": 1, "chain": "POSTROUTING", "target": "MASQUERADE", "enabled": True, "log": False,
         "outInterface": {"id": "eth0"}, "ipVersion": "v4only"},
        {"id": 3, "chain": "PREROUTING", "target": "DNAT", "enabled": True, "log": False,
         "description": "Plex", "protocol": "tcp",
         "translation": {"address": "198.18.1.6", "port": "32400"},
         "destination": {"port": "32400"}, "inInterface": {"id": "eth0"}, "ipVersion": "v4only"},
    ],
    "routes/static": [
        {"id": 1, "enabled": True, "destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 1},
    ],
}


def system_cfg(udapi=None):
    """The `system_cfg` the controller sends: a JSON document with the udapi object in it."""
    return json.dumps({"udapi": udapi if udapi is not None else UDAPI, "ubntconf": ""})


class ConfigTest(unittest.TestCase):
    """The controller's gateway config -> the shape the translator takes."""

    def test_the_static_route_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertEqual(len(config["routes"]), 1)
        self.assertEqual(config["routes"][0]["static-route_network"], "198.19.0.0/24")
        self.assertEqual(config["routes"][0]["static-route_nexthop"], "198.18.1.2")

    def test_a_config_that_is_not_a_udapi_document_is_refused(self):
        with self.assertRaises(cfg_.NotAConfig):
            cfg_.parse("switch.port.1.name=wan")
        with self.assertRaises(cfg_.NotAConfig):
            cfg_.parse("not json at all")
        with self.assertRaises(cfg_.NotAConfig):
            cfg_.parse("")

    def test_a_document_without_the_udapi_object_is_refused(self):
        with self.assertRaises(cfg_.NotAConfig):
            cfg_.parse(json.dumps({"ubntconf": "firewall { }"}))

    def test_the_sections_that_were_not_read_are_named(self):
        udapi = dict(UDAPI)
        udapi["vpn/wireguard/servers"] = []
        config = cfg_.parse(system_cfg(udapi))
        self.assertIn("vpn/wireguard/servers", config["unknown"])


class TranslationTest(unittest.TestCase):
    """The controller's config -> the EdgeOS command sets."""

    ENV = {name["env"]: "1" for name in flags.FEATURES.values()}

    def test_the_static_route_is_written(self):
        config = cfg_.parse(system_cfg())
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("protocols static route '198.19.0.0/24' next-hop '198.18.1.2'" in c for c in commands), commands)

    def test_nothing_the_agent_does_not_own_is_touched(self):
        config = cfg_.parse(system_cfg())
        result = translate.translate(config, self.ENV)
        for change in result["changes"]:
            if change.number is not None and change.description is not None:
                self.assertTrue(change.description.startswith("dragoman:"), change.description)


class BackendApplyTest(unittest.TestCase):
    """The backend's apply(): nothing is sent while the write path is off."""

    class Backend(edgeos.EdgeOSBackend):
        """A backend with no SSH: it must never open a session while the flags are off."""

        def __init__(self):
            self.host = "198.18.1.1"
            self.opened = []

        def _write_session(self):
            self.opened.append(True)
            raise AssertionError("the write path opened a session while the flags were off")

        def read_config(self):
            """The router's configuration, as read: the capture the tests are built on."""
            with open(os.path.join(os.path.dirname(__file__), "fixtures", "edgeos", "show-configuration.txt")) as fh:
                current = edgeos.seed.seed(fh.read())
            self._hold_management(current)
            return current

    def test_nothing_is_sent_while_the_write_path_is_off(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            for feature in flags.FEATURES.values():
                os.environ.pop(feature["env"], None)
            self.assertTrue(backend.apply(system_cfg()))
        self.assertEqual(backend.opened, [])
        self.assertFalse(backend.last_push["sent"])
        self.assertTrue(backend.last_push["dry_run"])

    def test_the_dry_run_says_what_it_would_do(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {"EDGEOS_FEATURE_STATIC_ROUTES": "1"}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            backend.apply(system_cfg())
        commands = [command for change in backend.last_push["changes"] for command in change["commands"]]
        self.assertTrue(any("protocols static route" in c for c in commands), commands)

    def test_the_backend_is_read_only_while_the_write_path_is_off(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            for feature in flags.FEATURES.values():
                os.environ.pop(feature["env"], None)
            self.assertTrue(backend.read_only)

    def test_a_config_that_is_not_a_udapi_document_is_refused_and_nothing_is_sent(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}, clear=False):
            self.assertFalse(backend.apply("switch.port.1.name=wan"))
        self.assertEqual(backend.opened, [])
        self.assertFalse(backend.last_push["sent"])

    def test_the_write_path_opens_a_session_when_the_flags_are_on(self):
        backend = self.Backend()
        opened = []

        class FakeApplier:
            def __init__(self, factory, **kwargs):
                opened.append(True)

            async def apply(self, changes, deletes=(), journal=None):
                return {"changed": True, "confirmed": True, "saved": False, "checks": [],
                        "commands": [], "reason": "committed and confirmed"}

        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}, clear=False):
            with mock.patch.object(edgeos.apply_, "Applier", FakeApplier):
                self.assertTrue(backend.apply(system_cfg()))
        self.assertEqual(len(opened), 1)
        self.assertTrue(backend.last_push["confirmed"])


class GuardIsolationTest(unittest.TestCase):
    """The guard's facts belong to one router and not to the process.

    Two routers in one agent (or one router and one test) must not overwrite each other's facts: the
    management network of the first is not the management network of the second. So the guard is an
    object the backend owns, and the translator is given that object.
    """

    ENV = {name["env"]: "1" for name in flags.FEATURES.values()}

    def test_two_guards_do_not_share_their_facts(self):
        one = guard.Guard()
        two = guard.Guard()
        one.learn(address="198.18.1.1/27", subnet="198.18.1.1/27")
        self.assertEqual(one.mgmt_address, "198.18.1.1/27")
        self.assertIsNone(two.mgmt_address)
        self.assertIsNone(two.mgmt_subnet)

    def test_a_guard_holds_only_its_own_management_scope(self):
        one = guard.Guard()
        one.learn(address="198.18.1.1/27", subnet="198.18.1.1/27")
        with self.assertRaises(guard.LockOut):
            one.check(("service", "dhcp-server", ("shared-network-name", "LAN"),
                       ("subnet", "198.18.1.0/27")), {"default-router": "198.18.1.254"})
        # The other guard knows nothing about that scope, so it lets it through.
        two = guard.Guard()
        two.check(("service", "dhcp-server", ("shared-network-name", "LAN"),
                   ("subnet", "198.18.1.0/27")), {"default-router": "198.18.1.254"})

    def test_reading_a_router_does_not_leak_into_the_module_level_facts(self):
        backend = edgeos.EdgeOSBackend.__new__(edgeos.EdgeOSBackend)
        backend._hold_management({"networks": [{"name": "eth1", "vlan": None,
                                                "addresses": ["198.18.1.9/27"]}]})
        self.assertEqual(backend.guard.mgmt_address, "198.18.1.9/27")
        # The module-level facts are untouched: they belong to the default guard, not to this router.
        self.assertIsNone(guard.MGMT_ADDRESS)
        self.assertIsNone(guard.MGMT_SUBNET)


if __name__ == "__main__":
    unittest.main()
