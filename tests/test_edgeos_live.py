"""The live gateway data: the clients per network, the leases, the WAN, the routes, the throughput.

The fixture is the redacted output of an EdgeRouter Lite 3-Port on EdgeOS v3.0.1, recorded on
2026-12-24 (redacted/README.md). Every number here comes from that output.

What is tested: each figure against the real capture, the throughput from two counter samples,
and the promise that the whole of this path is read-only.
"""

import asyncio
import os
import unittest

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_live as live
from tests.emulator import edgeos as emulator
from tests.emulator.edgeos import Recorded

HERE = os.path.join(os.path.dirname(__file__), "fixtures", "edgeos")


def reading():
    """The whole reading, from the recorded transcripts."""
    rec = Recorded()
    answers, files = asyncio.run(edgeos.EdgeOS(rec).read())
    return edgeos.build(answers, files), rec


class Clients(unittest.TestCase):
    """The clients, per network."""

    def setUp(self):
        self.reading, _ = reading()

    def test_every_network_has_a_client_count(self):
        counts = live.client_counts(self.reading)
        self.assertEqual(sorted(counts), ["eth0", "eth1", "eth1.20", "eth1.30", "eth1.40", "eth2"])
        for name, counted in counts.items():
            with self.subTest(network=name):
                self.assertGreaterEqual(counted["clients"], 0)
                self.assertEqual(counted["leased"] + counted["arp"], counted["clients"])

    def test_the_lan_has_the_clients_the_router_knows(self):
        counts = live.client_counts(self.reading)
        # The LAN of the router (198.18.1.0/27) holds the router's own management network.
        self.assertIn("eth1", counts)
        # The VLAN 20 network holds the sixteen leases of the LAN pool.
        self.assertEqual(counts["eth1.20"]["leased"], 16)
        self.assertEqual(counts["eth1.20"]["dhcp_lease_count"], 16)

    def test_the_guest_network_has_no_leases_but_may_have_clients(self):
        counts = live.client_counts(self.reading)
        # The GuestLAN pool has no lease in the table, but the ARP table shows clients on it.
        self.assertEqual(counts["eth1.30"]["leased"], 0)
        self.assertGreater(counts["eth1.30"]["arp"], 0)

    def test_the_lease_count_comes_from_the_dhcp_server(self):
        """The DHCP server's own figure is what the controller reads, not the number of
        clients the router happens to see."""
        counts = live.client_counts(self.reading)
        # `show dhcp statistics`: the LAN pool has 66 addresses and 16 of them leased.
        self.assertEqual(counts["eth1.20"]["pool_leased"], 16)
        self.assertEqual(counts["eth1.20"]["pool_size"], 66)
        self.assertEqual(counts["eth1.20"]["pool_available"], 50)

    def test_the_clients_of_each_network_are_listed(self):
        clients = live.clients_by_network(self.reading)
        self.assertIn("eth1.20", clients)
        for entry in clients["eth1.20"]:
            self.assertRegex(entry["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
            self.assertTrue(entry["ip"].startswith("198.18.2."))
            self.assertEqual(entry["vlan"], 20)
            self.assertIn(entry["source"], ("dhcp", "arp"))

    def test_a_client_with_a_lease_keeps_the_lease_address_and_name(self):
        clients = live.clients_by_network(self.reading)
        by_mac = {entry["mac"]: entry for entry in clients["eth1.20"]}
        # The first lease of the capture is ESP_E16A3D at 198.18.2.10.
        self.assertEqual(by_mac["02:00:00:00:00:23"]["ip"], "198.18.2.10")
        self.assertEqual(by_mac["02:00:00:00:00:23"]["name"], "ESP_E16A3D")
        self.assertEqual(by_mac["02:00:00:00:00:23"]["source"], "dhcp")

    def test_the_arp_table_gives_the_clients_that_have_no_lease(self):
        """A client with a static address is in the ARP table and in no other."""
        arp = live.arp_clients(self.reading)
        every = [entry for entries in arp.values() for entry in entries]
        self.assertGreater(len(every), 30)
        for entry in every:
            self.assertRegex(entry["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
        # The ARP table is per interface, and the VLAN interfaces are named for their VLAN.
        self.assertIn("eth1.20", arp)
        self.assertEqual(arp["eth1.20"][0]["vlan"], 20)

    def test_the_lease_table_carries_the_pool_and_the_network(self):
        leases = live.lease_table(self.reading)
        self.assertEqual(len(leases), 16)
        for lease in leases:
            self.assertIn(lease["pool"], ("LAN", "GuestLAN"))
            self.assertIsNotNone(lease["network"])
            self.assertIsInstance(lease["expiry"], int)
        first = leases[0]
        self.assertEqual(first["ip"], "198.18.2.10")
        self.assertEqual(first["pool"], "LAN")
        self.assertEqual(first["network"], "eth1.20")
        self.assertEqual(first["vlan"], 20)


class Wan(unittest.TestCase):
    """The WAN's own state."""

    def setUp(self):
        self.reading, _ = reading()
        self.wan = live.wan_state(self.reading)

    def test_the_wan_is_up_and_is_the_router_s_eth0(self):
        self.assertEqual(self.wan["interface"], "eth0")
        self.assertTrue(self.wan["up"])
        self.assertTrue(self.wan["admin_up"])
        self.assertEqual(self.wan["speed"], 1000)
        self.assertTrue(self.wan["full_duplex"])
        self.assertEqual(self.wan["description"], "WAN")

    def test_a_redacted_address_is_not_reported_as_an_address(self):
        """The capture has the public address redacted. The agent reports no address it cannot
        name, rather than the text of the redaction."""
        self.assertIsNone(self.wan["address"])
        self.assertIsNone(self.wan["gateway"])

    def test_the_default_route_is_there(self):
        self.assertIsNotNone(self.wan["default_route"])
        self.assertEqual(self.wan["default_route"]["prefix"], "0.0.0.0/0")
        self.assertEqual(self.wan["default_route"]["intf"], "eth0")

    def test_the_wan_of_a_router_with_a_named_address_is_reported(self):
        """The reading is taken from the device, so a reading with a plain address reports it."""
        other, _ = reading()
        other["detail"]["eth0"]["addresses"] = ["203.0.113.7/24"]
        other["routes"][0]["via"] = "203.0.113.1"
        wan = live.wan_state(other)
        self.assertEqual(wan["address"], "203.0.113.7")
        self.assertEqual(wan["prefix"], "24")
        self.assertEqual(wan["gateway"], "203.0.113.1")


class Routing(unittest.TestCase):
    """The routing table."""

    def setUp(self):
        self.reading, _ = reading()

    def test_the_routes_are_the_router_s_own(self):
        routes = live.routing_table(self.reading)
        prefixes = [r["prefix"] for r in routes]
        self.assertIn("0.0.0.0/0", prefixes)
        self.assertIn("198.18.1.0/27", prefixes)
        default = [r for r in routes if r["default"]][0]
        self.assertTrue(default)
        self.assertEqual(default["interface"], "eth0")

    def test_a_connected_route_is_marked_as_one(self):
        routes = live.routing_table(self.reading)
        connected = [r for r in routes if r["connected"]]
        self.assertEqual([r["prefix"] for r in connected],
                         ["198.18.1.0/27", "198.18.2.0/25", "198.18.3.0/25", "198.18.4.0/24", "127.0.0.0/8"])
        self.assertFalse([r for r in routes if r["default"]][0]["connected"])


class Throughput(unittest.TestCase):
    """The throughput, from two counter samples."""

    def setUp(self):
        self.reading, _ = reading()

    def _moved(self, name, rx_delta, tx_delta):
        """A copy of the reading with the counters of one interface moved."""
        import copy
        other = copy.deepcopy(self.reading)
        counters = other["detail"][name]["counters"]
        counters["rx_bytes"] += rx_delta
        counters["tx_bytes"] += tx_delta
        return other

    def test_the_rate_is_the_change_over_the_time(self):
        other = self._moved("eth0", 1000, 2000)
        rates = live.throughput(self.reading, other, 10)
        self.assertAlmostEqual(rates["eth0"]["rx_bps"], 100.0)
        self.assertAlmostEqual(rates["eth0"]["tx_bps"], 200.0)
        self.assertEqual(rates["eth0"]["rx_bytes"], 1000)
        self.assertEqual(rates["eth0"]["tx_bytes"], 2000)

    def test_an_interface_that_did_not_move_has_no_traffic(self):
        rates = live.throughput(self.reading, self._moved("eth0", 0, 0), 10)
        self.assertEqual(rates["eth0"]["rx_bps"], 0)
        self.assertEqual(rates["eth0"]["tx_bps"], 0)

    def test_a_counter_that_went_backwards_gives_no_rate(self):
        """The interface was reset (or the router rebooted): the rate would be nonsense, so
        the interface is left out."""
        import copy
        other = copy.deepcopy(self.reading)
        other["detail"]["eth0"]["counters"]["rx_bytes"] = 0
        other["detail"]["eth0"]["counters"]["tx_bytes"] = 0
        rates = live.throughput(self.reading, other, 10)
        self.assertNotIn("eth0", rates)

    def test_no_time_between_the_samples_gives_no_rate(self):
        self.assertEqual(live.throughput(self.reading, self._moved("eth0", 100, 100), 0), {})
        self.assertEqual(live.throughput(self.reading, self._moved("eth0", 100, 100), -5), {})

    def test_the_first_reading_gives_no_rate_and_the_second_does(self):
        rates = live.Rates()
        first = rates.apply(self.reading, now=1000.0)
        self.assertEqual(first, {})
        other = self._moved("eth0", 3000, 6000)
        second = rates.apply(other, now=1010.0)
        self.assertAlmostEqual(second["eth0"]["rx_bps"], 300.0)
        self.assertAlmostEqual(second["eth0"]["tx_bps"], 600.0)

    def test_a_stale_reading_repeats_the_rates_and_keeps_the_baseline(self):
        rates = live.Rates()
        rates.apply(self.reading, now=1000.0)
        other = self._moved("eth0", 3000, 6000)
        second = rates.apply(other, now=1010.0)
        stale = rates.apply(other, now=1020.0, stale=True)
        self.assertEqual(stale, second)
        # The baseline was kept (it is still the reading with 3000 more bytes), so the next real
        # reading is measured against it and not against the stale one.
        third = rates.apply(self._moved("eth0", 4000, 8000), now=1030.0)
        # 4000 - 3000 = 1000 bytes in 20 seconds.
        self.assertAlmostEqual(third["eth0"]["rx_bps"], 50.0)


class Payload(unittest.TestCase):
    """The live figures in the inform payload."""

    def setUp(self):
        self.reading, _ = reading()
        self.payload = edgeos.gateway_payload(self.reading, {"adopted": True, "now": 1798128000},
                                              "198.18.1.6", "http://198.18.1.6:8080/inform")

    def test_the_payload_carries_the_wan_state(self):
        self.assertIn("wan_state", self.payload)
        self.assertEqual(self.payload["wan_state"]["interface"], "eth0")
        self.assertTrue(self.payload["wan_state"]["up"])

    def test_the_payload_carries_the_client_counts(self):
        counts = self.payload["client_counts"]
        self.assertEqual(counts["eth1.20"]["leased"], 16)

    def test_the_payload_carries_the_lease_table_and_the_routing_table(self):
        self.assertEqual(len(self.payload["dhcp_leases"]), 16)
        self.assertTrue(self.payload["routing_table"])

    def test_the_networks_of_the_payload_carry_their_client_counts(self):
        nets = {n["name"]: n for n in self.payload["network_table"]}
        self.assertEqual(nets["eth1.20"]["active_dhcp_lease_count"], 16)
        self.assertGreater(nets["eth1.20"]["client_count"], 0)

    def test_the_throughput_reaches_the_interfaces_and_the_networks(self):
        other = dict(self.reading)
        import copy
        other = copy.deepcopy(self.reading)
        other["detail"]["eth0"]["counters"]["rx_bytes"] += 5000
        payload = edgeos.gateway_payload(other, {"adopted": True, "now": 1798128000},
                                         "198.18.1.6", "http://198.18.1.6:8080/inform",
                                         rates={"eth0": {"rx_bps": 500.0, "tx_bps": 0.0}})
        # The rate was measured on the EdgeRouter's eth0 (its WAN), which the if_table calls the UXG's eth1: look the
        # entry up by the router's own name, which is what `ifname` carries.
        interfaces = {i["ifname"]: i for i in payload["if_table"]}
        self.assertEqual(interfaces["eth0"]["rx_bps"], 500.0)
        self.assertEqual(interfaces["eth0"]["name"], "eth1")
        self.assertEqual(interfaces["eth1"]["rx_bps"], 0)           # the LAN had none
        networks = {n["name"]: n for n in payload["network_table"]}
        self.assertEqual(networks["eth0"]["stats"]["rx_bps"], 500.0)

    def test_the_wan_uptime_follows_the_wan_s_own_state(self):
        self.assertEqual(self.payload["uptime_stats"]["WAN"]["uptime"],
                         self.reading["uptime"])


class BackendSeedAndDrift(unittest.TestCase):
    """The backend's own seed and drift: the router's configuration, imported and compared."""

    class Fake(edgeos.EdgeOSBackend):
        """A backend whose SSH session is the recorded one."""

        def __init__(self):
            self.host = "198.18.1.1"
            self._reading = None
            self._error = None
            self._last = 0.0
            self._rates = live.Rates()
            self._seed = None
            self._seed_error = None
            self.rec = emulator.Recorded()

        def _ask(self):
            """The same shape as the backend's own: a coroutine that gives the answers and the files."""
            async def go():
                return await edgeos.EdgeOS(self.rec).read()
            return go()

    def test_the_seed_of_the_real_capture_is_the_router_s_own_configuration(self):
        backend = self.Fake()
        got = backend.seed()
        self.assertIsNotNone(got)
        self.assertTrue(got["read_only"])
        self.assertFalse(got["pushed"])
        self.assertEqual([n["name"] for n in got["networks"]],
                         ["eth1", "eth1.20", "eth1.30", "eth1.40", "eth2"])
        # Every object says the router owns it.
        for network in got["networks"]:
            self.assertEqual(network["owned_by"], "router")

    def test_the_drift_of_an_unchanged_router_is_nothing(self):
        backend = self.Fake()
        report = backend.drift()
        self.assertTrue(report["available"])
        self.assertTrue(report["in_sync"])
        self.assertEqual(report["count"], 0)
        self.assertFalse(report["repaired"])

    def test_the_drift_of_a_changed_router_is_reported(self):
        """The configuration the router answers with is changed, and the drift says so.

        This is the real case: the controller imported the configuration when it started, and
        somebody changed the router by hand after that. The seed is the old one, the running
        configuration is the new one, and the difference is reported.
        """
        backend = self.Fake()
        backend.seed()                       # the seed: the configuration as it was
        # The router's answer changes under the backend's feet.
        backend.rec.transcripts["show configuration"] = backend.rec.transcripts["show configuration"].replace(
            "address 198.18.1.1/27", "address 198.18.1.9/27")
        report = backend.drift()
        self.assertFalse(report["in_sync"])
        self.assertGreater(report["count"], 0)
        self.assertFalse(report["repaired"])
        # The difference names the network and the field that changed.
        paths = [tuple(difference["path"]) for difference in report["differences"]]
        self.assertIn(("network", "eth1", "addresses"), paths)
        self.assertIn(("interface", "eth1", "addresses"), paths)

    def test_the_drift_of_a_router_that_gained_a_network_is_reported(self):
        """A network the router did not have before shows up as an extra."""
        backend = self.Fake()
        backend.seed()
        backend.rec.transcripts["show configuration"] = backend.rec.transcripts["show configuration"].replace(
            "        vif 40 {\n", "        vif 50 {\n            address 198.18.5.2/24\n            description New\n        }\n        vif 40 {\n")
        report = backend.drift()
        self.assertFalse(report["in_sync"])
        self.assertIn("extra", [difference["kind"] for difference in report["differences"]])

    def test_the_drift_of_a_router_that_lost_a_network_is_reported(self):
        """A network the router had before and does not have now shows up as missing."""
        backend = self.Fake()
        backend.seed()
        backend.rec.transcripts["show configuration"] = backend.rec.transcripts["show configuration"].replace(
            "        vif 40 {\n            address 198.18.4.2/24\n            address dhcpv6\n            description Testing\n        }\n", "")
        report = backend.drift()
        self.assertFalse(report["in_sync"])
        self.assertIn("missing", [difference["kind"] for difference in report["differences"]])

    def test_the_drift_of_a_router_whose_dhcp_scope_changed_is_reported(self):
        """A DHCP scope that changed is a difference too."""
        backend = self.Fake()
        backend.seed()
        backend.rec.transcripts["show configuration"] = backend.rec.transcripts["show configuration"].replace(
            "                lease 86400", "                lease 3600")
        report = backend.drift()
        self.assertFalse(report["in_sync"])
        self.assertIn(("dhcp_scope", "LAN", "lease"),
                      [tuple(difference["path"]) for difference in report["differences"]])

    def test_the_drift_repairs_nothing(self):
        """The report names the differences and changes nothing."""
        backend = self.Fake()
        backend.seed()
        backend.rec.transcripts["show configuration"] = backend.rec.transcripts["show configuration"].replace(
            "address 198.18.1.1/27", "address 198.18.1.9/27")
        report = backend.drift()
        self.assertTrue(report["read_only"])
        self.assertFalse(report["repaired"])
        self.assertEqual(report["repaired_count"], 0)
        # The router was not asked to do anything about it.
        self.assertNotIn("commit", " ".join(backend.rec.asked))
        self.assertNotIn("set ", " ".join(backend.rec.asked))

    def test_the_drift_says_so_when_the_configuration_cannot_be_read(self):
        class Broken(self.Fake):
            def _ask(self):
                raise ConnectionError("no route to the router")

        backend = Broken()
        report = backend.drift()
        self.assertFalse(report["available"])
        self.assertFalse(report["in_sync"])
        self.assertIn("could not be read", report["summary"])


class ReadOnly(unittest.TestCase):
    """The promise that the live path cannot write to the router."""

    def test_the_live_module_imports_no_client(self):
        import ast
        path = os.path.join(tests.util.ROOT, "agent", "edgeos_live.py")
        with open(path) as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in getattr(node, "names", [])]
                module_name = getattr(node, "module", None) or ""
                for name in names + ([module_name] if module_name else []):
                    self.assertNotIn(name, ("asyncssh", "subprocess", "socket", "paramiko"))

    def test_the_configuration_is_a_read_on_the_allow_list(self):
        """`show configuration` is on the allow-list: it says what the router runs and changes
        nothing. Every write is still refused."""
        self.assertIn("show configuration", edgeos.ALLOWED)
        for command in ("commit", "configure", "set system host-name x", "delete", "load", "save"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_command(command)

    def test_the_emulator_answers_the_configuration(self):
        rec = emulator.Recorded()
        self.assertIn("show configuration", rec.transcripts)


if __name__ == "__main__":
    unittest.main()
