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

    def test_the_udapi_document_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertEqual(len(config["networks"]), 2)
        self.assertEqual(config["wan"]["mode"], "dhcp")

    def test_a_bridge_is_a_network(self):
        config = cfg_.parse(system_cfg())
        by_vlan = {network["vlan"]: network for network in config["networks"]}
        self.assertIn(20, by_vlan)
        self.assertEqual(by_vlan[20]["ip_subnet"], "198.18.2.2/25")
        self.assertEqual(by_vlan[20]["name"], "Personal")

    def test_the_dhcp_server_becomes_the_scope_of_its_network(self):
        config = cfg_.parse(system_cfg())
        by_vlan = {network["vlan"]: network for network in config["networks"]}
        self.assertTrue(by_vlan[20]["dhcpd_enabled"])
        self.assertEqual(by_vlan[20]["dhcpd_start"], "198.18.2.10")
        self.assertEqual(by_vlan[20]["dhcpd_stop"], "198.18.2.75")
        self.assertEqual(by_vlan[20]["dhcpd_gateway"], "198.18.2.2")
        self.assertEqual(by_vlan[20]["dhcpd_leasetime"], 3600)

    def test_the_static_leases_become_the_mappings(self):
        config = cfg_.parse(system_cfg())
        by_vlan = {network["vlan"]: network for network in config["networks"]}
        mappings = by_vlan[0]["dhcpd_static_mappings"]
        self.assertEqual(mappings, [{"mac": "02:00:00:00:01:04", "ip": "198.18.1.20"}])

    def test_the_controllers_own_reservation_is_left_out(self):
        # The controller hard-codes one lease: the default address of an unconfigured device. It
        # is not a client's address and it is not written.
        config = cfg_.parse(system_cfg())
        by_vlan = {network["vlan"]: network for network in config["networks"]}
        for mapping in by_vlan[0].get("dhcpd_static_mappings") or []:
            self.assertNotEqual(mapping["mac"], "00:00:00:00:00:00")

    def test_the_masquerade_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertTrue(config["nat"]["masquerade"])

    def test_the_port_forward_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertEqual(len(config["port_forwards"]), 1)
        forward = config["port_forwards"][0]
        self.assertEqual(forward["forwarding_ip"], "198.18.1.6")
        self.assertEqual(forward["forwarding_port"], "32400")
        self.assertEqual(forward["forwarding_port_to"], "32400")
        self.assertEqual(forward["protocol"], "tcp")

    def test_the_static_route_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertEqual(len(config["routes"]), 1)
        self.assertEqual(config["routes"][0]["static-route_network"], "198.19.0.0/24")
        self.assertEqual(config["routes"][0]["static-route_nexthop"], "198.18.1.2")

    def test_only_the_rule_sets_edgeos_has_are_read(self):
        config = cfg_.parse(system_cfg())
        # LAN_IN is not one of the two EdgeOS has, so its rules are not read at all.
        self.assertEqual({rule["ruleset"] for rule in config["firewall"]}, {"WAN_IN"})

    def test_the_dns_forwarder_is_read(self):
        config = cfg_.parse(system_cfg())
        self.assertEqual(config["dns"]["listen_on"], ["br0", "br20"])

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


class InterfaceMappingTest(unittest.TestCase):
    """The controller's interface names -> the router's own."""

    def test_the_vlan_interfaces_sit_on_the_routers_lan(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        for network in config["networks"]:
            self.assertEqual(network["interface"], "eth1")

    def test_the_bridges_become_the_vlan_interfaces(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        self.assertEqual(config["dns"]["listen_on"], ["eth1", "eth1.20"])

    def test_the_masquerade_leaves_by_the_routers_wan(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        self.assertEqual(config["nat"]["interface"], "eth0")

    def test_the_routers_own_names_are_used_when_the_caller_has_them(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()), router_wan="eth2", router_lan="eth3")
        self.assertEqual(config["nat"]["interface"], "eth2")
        for network in config["networks"]:
            self.assertEqual(network["interface"], "eth3")


class TranslationTest(unittest.TestCase):
    """The controller's config -> the EdgeOS command sets."""

    ENV = {name["env"]: "1" for name in flags.FEATURES.values()}

    def test_the_networks_become_vifs_on_the_routers_lan(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("interfaces ethernet eth1 vif 20 address '198.18.2.2/25'" in c
                            for c in commands), commands)

    def test_the_untagged_lan_is_not_written(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertFalse(any("vif 0 " in c for c in commands), commands)
        self.assertFalse(any("address '198.18.1.1/27'" in c for c in commands), commands)

    def test_the_dhcp_scope_is_written(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("dhcp-server shared-network-name" in c and "198.18.2.0/25" in c for c in commands),
                        commands)

    def test_the_static_mapping_is_written(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("static-mapping" in c and "02:00:00:00:01:04" in c for c in commands), commands)

    def test_the_masquerade_is_written_as_the_agents_own_nat_rule(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("service nat rule 5100" in c and "masquerade" in c for c in commands), commands)

    def test_the_port_forward_is_written_as_the_agents_own_rule(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("port-forward rule 5200" in c for c in commands), commands)

    def test_the_firewall_rule_is_written_in_the_wan_in_set(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("firewall name WAN_IN rule 5000" in c for c in commands), commands)

    def test_the_static_route_is_written(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("protocols static route '198.19.0.0/24' next-hop '198.18.1.2'" in c for c in commands), commands)

    def test_the_wans_addressing_is_refused_by_the_guard(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV)
        refused = [item for item in result["refused"] if item["feature"] == "wan"]
        self.assertTrue(refused)
        self.assertIn("lock-out", refused[0]["kind"])

    def test_nothing_the_agent_does_not_own_is_touched(self):
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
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
        with mock.patch.dict(os.environ, {"EDGEOS_FEATURE_NAT": "1"}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            backend.apply(system_cfg())
        commands = [command for change in backend.last_push["changes"] for command in change["commands"]]
        self.assertTrue(any("service nat rule" in c for c in commands), commands)

    def test_the_backend_is_read_only_while_the_write_path_is_off(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            for feature in flags.FEATURES.values():
                os.environ.pop(feature["env"], None)
            self.assertTrue(backend.read_only)

    def test_a_config_that_is_not_a_udapi_document_is_refused_and_nothing_is_sent(self):
        backend = self.Backend()
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}, clear=False):
            self.assertFalse(backend.apply("switch.port.1.name=wan"))
        self.assertEqual(backend.opened, [])
        self.assertFalse(backend.last_push["sent"])

    def test_the_write_path_opens_a_session_when_the_flags_are_on(self):
        backend = self.Backend()
        opened = []

        class FakeApplier:
            def __init__(self, factory, **kwargs):
                opened.append(True)

            async def apply(self, changes):
                return {"changed": True, "confirmed": True, "saved": False, "checks": [],
                        "commands": [], "reason": "committed and confirmed"}

        backend._owned_objects = lambda current=None: []
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}, clear=False):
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

    def test_the_backend_owns_its_guard_and_the_translator_uses_it(self):
        backend = edgeos.EdgeOSBackend.__new__(edgeos.EdgeOSBackend)
        backend.guard.learn(address="198.18.1.1/27", subnet="198.18.1.1/27")
        config = cfg_.map_interfaces(cfg_.parse(system_cfg()))
        result = translate.translate(config, self.ENV, backend.guard)
        # The management scope (198.18.1.0/27) is held, and the other scope is written.
        refused = [item["reason"] for item in result["refused"] if item["feature"] == "dhcp"]
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("subnet '198.18.2.0/25'" in c for c in commands), commands)
        self.assertFalse(any("subnet '198.18.1.0/27'" in c for c in commands), commands)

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
