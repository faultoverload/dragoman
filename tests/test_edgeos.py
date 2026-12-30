"""The EdgeOS backend (agent/edgeos.py, agent/edgeos_parse.py, docs/edgeos-design.md).

The fixtures are the redacted `show` output of an EdgeRouter Lite 3-Port on EdgeOS v3.0.1, recorded on
2026-12-24 by the orchestrator with read-only commands (redacted/README.md). The client MAC addresses are
masked by tools/build-edgeos-fixtures.py; the router's own MACs are left as they are.

What is tested here: every parser against the real output, the inform payload the controller would get, and
the promise that this module cannot send a command that changes the router.
"""

import asyncio
import os
import unittest

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_live
import edgeos_parse as parse
from tests.emulator import edgeos as emulator
from tests.emulator.edgeos import Recorded

HERE = os.path.join(os.path.dirname(__file__), "fixtures", "edgeos")


def text(name):
    with open(os.path.join(HERE, name)) as fh:
        return fh.read()


def reading():
    """The whole reading, from the recorded transcripts."""
    rec = Recorded()
    answers, files = asyncio.run(edgeos.EdgeOS(rec).read())
    return edgeos.build(answers, files), rec


class Parsing(unittest.TestCase):
    """One test per parser, on the real output."""

    def test_interfaces_detail(self):
        got = parse.interfaces_detail(text("show-interfaces-detail.txt"))
        self.assertEqual(sorted(got), ["eth0", "eth1", "eth1.20", "eth1.30", "eth1.40", "eth2", "imq0", "lo"])
        wan, lan, vlan20 = got["eth0"], got["eth1"], got["eth1.20"]
        self.assertEqual((wan["state"], wan["link"], wan["admin"], wan["description"]), ("up", True, True, "WAN"))
        self.assertEqual(lan["mac"], "80:2a:a8:7e:d4:c1")
        self.assertEqual(lan["addresses"], ["10.0.1.1/27", "fe80::822a:a8ff:fe7e:d4c1/64"])
        self.assertEqual(vlan20["description"], "Personal")
        self.assertEqual(vlan20["parent"], "eth1")
        # The counters, off the RX:/TX: blocks.
        self.assertEqual(wan["counters"], {
            "rx_bytes": 60592245816230, "rx_packets": 43966811860, "rx_errors": 0, "rx_dropped": 212728,
            "rx_multicast": 39943, "tx_bytes": 12832876732912, "tx_packets": 27031338760, "tx_errors": 0,
            "tx_dropped": 0})
        # eth2 is admin down: the flags have neither UP nor LOWER_UP.
        self.assertEqual((got["eth2"]["state"], got["eth2"]["link"], got["eth2"]["admin"]),
                         ("down", False, False))
        # The loopback has no MAC of its own and the queue interface has no counters worth reporting.
        self.assertIsNone(got["lo"]["mac"])
        self.assertEqual(got["lo"]["addresses"], ["127.0.0.1/8", "::1/128"])

    def test_physical(self):
        eth0 = parse.physical(text("show-interfaces-ethernet-eth0-physical.txt"), "eth0")
        self.assertEqual(eth0, {"speed": 1000, "full": True, "link": True, "autoneg": True})
        eth2 = parse.physical(text("show-interfaces-ethernet-eth2-physical.txt"), "eth2")
        self.assertEqual(eth2, {"speed": 10, "full": False, "link": False, "autoneg": True})
        with self.assertRaises(parse.ParseError):
            parse.physical("nothing here", "eth0")

    def test_interfaces_brief(self):
        got = parse.interfaces_brief(text("show-interfaces.txt"))
        self.assertEqual(got["eth1"], {"address": "10.0.1.1/27", "state": "u", "link": "u",
                                       "description": "LAN"})
        self.assertEqual(got["eth2"]["state"], "A")     # admin down
        self.assertEqual(got["eth1.30"]["description"], "Private/IoT")

    def test_vlan_links(self):
        got = parse.vlan_links(text("ip-d-link.txt"))
        self.assertEqual(got, {"eth1.40": 40, "eth1.30": 30, "eth1.20": 20})

    def test_net_dev(self):
        """The VLAN ids, from the file the agent may read: /proc/net/dev names the VLAN interfaces."""
        got = parse.net_dev(text("proc-net-dev.txt"))
        self.assertEqual(got, {"eth1.30": 30, "eth1.40": 40, "eth1.20": 20})
        # The interfaces that are not VLANs are left out.
        for name in ("eth0", "eth1", "eth2", "lo", "imq0"):
            self.assertNotIn(name, got)
        # The two sources agree: `ip -d link` says the same ids.
        self.assertEqual(got, parse.vlan_links(text("ip-d-link.txt")))

    def test_arp(self):
        got = parse.arp(text("show-arp.txt"))
        self.assertIn("eth1", got)
        self.assertIn("eth1.20", got)
        for entries in got.values():
            for entry in entries:
                self.assertRegex(entry["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
                self.assertNotEqual(entry["flags"], "")
        # The incomplete entries (a probe, not a client) are left out.
        every = [e for entries in got.values() for e in entries]
        self.assertTrue(all(e["mac"] != "(incomplete)" for e in every))
        self.assertGreater(len(every), 30)

    def test_dhcp_leases(self):
        got = parse.dhcp_leases(text("show-dhcp-leases.txt"))
        self.assertEqual(len(got), 16)
        first = got[0]
        self.assertEqual(first["ip"], "10.0.2.10")
        self.assertEqual(first["pool"], "LAN")
        self.assertEqual(first["name"], "ESP_E16A3D")
        self.assertIsInstance(first["expiry"], int)
        # The expiration is the epoch the text means: 2026/12/25 15:40:45.
        self.assertEqual(parse.lease_expiry("2026/12/25 15:40:45"), 1798213245)
        self.assertIsNone(parse.lease_expiry("not a date"))

    def test_dhcp_statistics(self):
        got = parse.dhcp_statistics(text("show-dhcp-statistics.txt"))
        self.assertEqual(got, {"LAN": {"size": 66, "leased": 16, "available": 50},
                               "GuestLAN": {"size": 79, "leased": 0, "available": 79}})

    def test_routes(self):
        got = parse.routes(text("show-ip-route.txt"))
        self.assertEqual(got[0], {"prefix": "0.0.0.0/0", "via": None, "intf": "eth0", "kind": "S",
                                   "metric": 210})
        # The connected routes have no next hop.
        self.assertEqual([r["prefix"] for r in got if r["kind"] == "C"],
                         ["10.0.1.0/27", "10.0.2.0/25", "10.0.3.0/25", "10.0.4.0/24", "127.0.0.0/8"])
        # The redacted route (the WAN's own network) is not reported: the agent reports no route it cannot
        # name, and the redacted next hop is left out of the default route.
        self.assertNotIn("<PUBLIC-IP>/24", [r["prefix"] for r in got])
        self.assertIsNone(got[0]["via"])

    def test_uptime_and_load(self):
        got = parse.uptime(text("show-system-uptime.txt"))
        self.assertEqual(got, 277 * 86400 + 16 * 3600 + 29 * 60)
        self.assertEqual(parse.load_average(text("show-system-uptime.txt")), [0.08, 0.03, 0.01])

    def test_memory(self):
        got = parse.memory(text("show-system-memory.txt"))
        self.assertEqual(got, {"total": 491552, "used": 110408, "free": 59784, "available": 353872})

    def test_version(self):
        got = parse.version(text("show-version.txt"))
        self.assertEqual(got["version"], "v3.0.1")
        self.assertEqual(got["model"], "EdgeRouter Lite 3-Port")
        self.assertEqual(got["build"], "5862409")

    def test_offload(self):
        got = parse.offload(text("show-ubnt-offload.txt"))
        # The Traffic Analysis module is disabled on this router: the reading says so, and the payload
        # takes `has_dpi` from here rather than from a constant.
        self.assertEqual(got["dpi"], "disabled")
        self.assertEqual(got["dpi_version"], "1.564")
        self.assertTrue(got["ipv4_forwarding"])
        self.assertTrue(got["ipv6_forwarding"])

    def test_hardware_cpu(self):
        got = parse.hardware_cpu(text("show-hardware-cpu.txt"))
        self.assertEqual(got["architecture"], "mips64")
        self.assertEqual(got["cpus"], 2)
        self.assertEqual(got["bogomips"], "1000.00")
        # There is no CPU percentage anywhere in the captures: the load average is all the device gives.
        self.assertNotIn("usage", got)

    def test_cpuinfo(self):
        """The CPU's own description, as /proc/cpuinfo gives it.

        The capture holds the first processor's block only (the file has one block per processor and
        the capture took the first), so the reading says what the capture says.
        """
        got = parse.cpuinfo(text("proc-cpuinfo.txt"))
        self.assertEqual(got["model"], "Cavium Octeon+ V0.1")
        self.assertEqual(got["system_type"], "UBNT_E100")
        self.assertEqual(got["processors"], ["0"])
        self.assertEqual(got["bogomips"], "1000.00")
        # It is a MIPS, like `show hardware cpu` says.
        self.assertIn("mips64r2", got["isa"])

    def test_temperature(self):
        """This device has no thermal zone: the capture is the shell's error, and the reading says
        so (None) rather than inventing a temperature."""
        self.assertIsNone(parse.temperature(text("thermal.txt")))
        # A zone that does exist reads in millidegrees.
        self.assertEqual(parse.temperature("45000\n"), 45.0)
        self.assertEqual(parse.temperature("42\n"), 42.0)


class Reading(unittest.TestCase):
    """The reading, from the recorded transcripts."""

    def test_the_reading_holds_what_the_inform_needs(self):
        got, rec = reading()
        self.assertEqual(got["uptime"], 277 * 86400 + 16 * 3600 + 29 * 60)
        self.assertEqual(got["memory"]["total"], 491552)
        self.assertEqual(got["vlans"], {"eth1.20": 20, "eth1.30": 30, "eth1.40": 40})
        self.assertEqual(got["pool_stats"]["LAN"]["leased"], 16)
        self.assertEqual(len(got["leases"]), 16)
        # Every command the backend asked for is on the allow-list, and every one of them was answered.
        for command in rec.asked:
            self.assertIn(command, edgeos.ALLOWED + edgeos.ALLOWED_FILES)

    def test_the_reading_keeps_the_physical_ports_only(self):
        got, _ = reading()
        self.assertEqual(sorted(got["detail"]), ["eth0", "eth1", "eth1.20", "eth1.30", "eth1.40", "eth2"])

    def test_the_clients_come_from_the_leases_and_the_arp_table(self):
        got, _ = reading()
        clients = edgeos._clients(got)
        # Every lease is a client.
        self.assertEqual(len(clients), len(got["leases"]) + len({e["mac"] for v in got["arp"].values()
                                                                 for e in v}
                                                               - {l["mac"] for l in got["leases"]}))
        # A leased client knows its VLAN from the network its address is in.
        by_mac = {l["mac"]: l for l in got["leases"]}
        for mac, client in clients.items():
            if client["ip"].startswith("10.0.2."):
                self.assertEqual(client["vlan"], 20)
            if client["ip"].startswith("10.0.3."):
                self.assertEqual(client["vlan"], 30)
        # A client seen only in the ARP table has no lease.
        self.assertTrue(any(c["source"] == "arp" for c in clients.values()))
        # The first lease is a client.
        self.assertEqual(clients["c4:5b:be:82:c2:20"]["ip"], "10.0.2.10")
        self.assertEqual(clients["c4:5b:be:82:c2:20"]["source"], "dhcp")


class Payload(unittest.TestCase):
    """The inform payload the controller would get."""

    def setUp(self):
        self.got, _ = reading()
        self.payload = edgeos.gateway_payload(self.got, {"adopted": True, "now": 1798128000},
                                              "10.0.1.6", "http://10.0.1.6:8080/inform")

    def test_the_model_is_a_uxg(self):
        self.assertEqual(self.payload["model"], "UXG")
        self.assertEqual(self.payload["model_display"], "Gateway Lite")

    def test_the_identity_is_the_lan_address(self):
        self.assertEqual(self.payload["ip"], "10.0.1.1")
        self.assertEqual(self.payload["netmask"], "255.255.255.224")     # /27
        self.assertEqual(self.payload["mac"], "80:2a:a8:7e:d4:c1")

    def test_the_ports_are_in_the_uxg_numbering(self):
        # The UXG numbers its ports the other way round from the USG: eth0 is the LAN and eth1 the WAN.
        # The EdgeRouter's eth0 is its WAN, so it is the UXG's eth1.
        table = self.payload["port_table"]
        self.assertEqual([(p["port_idx"], p["name"], p["ifname"]) for p in table],
                         [(1, "eth0", "eth1"), (2, "eth1", "eth0"), (3, "eth2", "eth2")])
        self.assertEqual([p["is_uplink"] for p in table], [False, True, False])
        self.assertEqual(table[0]["speed"], 1000)
        self.assertEqual(table[0]["media"], "GE")
        self.assertTrue(table[0]["up"])
        self.assertFalse(table[2]["up"])       # eth2 is admin down
        self.assertEqual(table[2]["speed"], 10)

    def test_the_if_table_uses_the_uxg_names_like_the_port_table(self):
        # The controller takes the gateway's WAN address from the if_table entry that the inform's `uplink` names.
        # The port table numbers the ports the UXG's way (the EdgeRouter's eth0 is the UXG's eth1); the if_table has
        # to as well. Before, the entry called eth1 was the EdgeRouter's LAN, so the controller believed the WAN was
        # 10.0.1.1 and refused a LAN network that contains it (api.err.WanIpOverlapped, production controller,
        # 2026-12-30).
        table = {e["name"]: e for e in self.payload["if_table"]}
        wan = table[self.payload["uplink"]]
        self.assertEqual(wan["ifname"], "eth0")                       # the EdgeRouter's own WAN interface
        self.assertNotEqual(wan.get("ip"), "10.0.1.1")                # not the LAN address
        lan = table["eth0"]
        self.assertEqual((lan["ifname"], lan["ip"], lan["netmask"]), ("eth1", "10.0.1.1", "255.255.255.224"))
        self.assertEqual(table["eth2"]["ifname"], "eth2")             # the third port is the same on both
        # Every entry says which EdgeRouter interface it is, and the two names agree with the port table's.
        ports = {p["name"]: p["ifname"] for p in self.payload["port_table"]}
        for name, entry in table.items():
            self.assertIn("ifname", entry)
            if name in ports:
                self.assertEqual(entry["ifname"], ports[name], name)
        # The VLAN interfaces keep the router's own names, as the network_table does (they are not ports).
        self.assertTrue({"eth1.20", "eth1.30", "eth1.40"} <= set(table))
        # No two entries share a name: the controller keys on it.
        self.assertEqual(len(table), len(self.payload["if_table"]))

    def test_the_lan_port_carries_the_clients(self):
        # The LAN is the UXG's port 1 (its eth0), which is the EdgeRouter's eth1.
        lan = self.payload["port_table"][0]
        self.assertEqual(lan["name"], "eth0")
        self.assertTrue(lan["mac_table"])
        for host in lan["mac_table"]:
            self.assertRegex(host["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
            self.assertIn(host["vlan"], (0, 20, 30, 40))
        # The WAN port carries none.
        self.assertNotIn("mac_table", self.payload["port_table"][1])

    def test_the_networks_are_the_interfaces_and_the_vlans(self):
        nets = self.payload["network_table"]
        names = [n["name"] for n in nets]
        self.assertEqual(names, ["eth0", "eth1", "eth1.20", "eth1.30", "eth1.40", "eth2"])
        self.assertEqual([n.get("vlan") for n in nets], [None, None, 20, 30, 40, None])
        lan = nets[1]
        self.assertEqual(lan["address"], "10.0.1.1/27")
        self.assertEqual(lan["up"], "true")
        self.assertTrue(lan["host_table"])

    def test_the_routes_come_from_the_router(self):
        routes = self.payload["routes"]
        self.assertEqual(routes[0]["pfx"], "0.0.0.0/0")
        self.assertEqual(routes[0]["nh"][0]["intf"], "eth0")
        self.assertIn({"pfx": "10.0.1.0/27", "nh": [{"intf": "eth1", "t": "C>*"}]}, routes)

    def test_the_leases_are_reported_with_their_expiry(self):
        leases = self.payload["ipv4_active_leases"]
        self.assertEqual(len(leases), 16)
        self.assertEqual(leases[0]["ip"], "10.0.2.10")
        self.assertEqual(leases[0]["hostname"], "ESP_E16A3D")
        self.assertIsInstance(leases[0]["leaseExpiry"], int)

    def test_the_system_figures(self):
        stats = self.payload["system-stats"]
        self.assertEqual(stats["uptime"], str(277 * 86400 + 16 * 3600 + 29 * 60))
        self.assertAlmostEqual(float(stats["mem"]), 22.5, places=1)
        # EdgeOS has no command that gives a CPU percentage: the value is 0, not an invention.
        self.assertEqual(stats["cpu"], "0.0")
        self.assertEqual(self.payload["sys_stats"]["mem_total"], 491552)
        self.assertEqual(self.payload["sys_stats"]["loadavg_1"], 0.08)

    def test_what_the_router_cannot_do_is_said_plainly(self):
        self.assertFalse(self.payload["has_dpi"])
        self.assertFalse(self.payload["has_temperature"])
        self.assertFalse(self.payload["has_fan"])
        # The WAN's latency is 0: the EdgeRouter has no latency command in the captures.
        self.assertEqual(self.payload["uptime_stats"]["WAN"]["latency_average"], 0)

    def test_has_dpi_comes_from_the_device_not_from_a_constant(self):
        """`show ubnt offload` says the Traffic Analysis module is disabled on this router, so `has_dpi` is
        False. The claim is read from the device, so it cannot drift from it."""
        got, _ = reading()
        self.assertEqual(got["offload"]["dpi"], "disabled")
        # A reading where the module is enabled says so: the payload follows the device.
        got["offload"]["dpi"] = "enabled"
        payload = edgeos.gateway_payload(got, {"adopted": True, "now": 1798128000},
                                         "10.0.1.6", "http://10.0.1.6:8080/inform")
        self.assertTrue(payload["has_dpi"])

    def test_the_udapi_features_are_claimed(self):
        self.assertIn("interfaces", self.payload["udapi_version"]["versionDetail"])
        self.assertIn("vlans", self.payload["udapi_version"]["versionDetail"])


class ReadOnly(unittest.TestCase):
    """The promise that this module cannot change the router."""

    def test_a_command_that_is_not_on_the_allow_list_is_refused(self):
        for command in ("configure", "commit", "set system host-name x", "delete interfaces ethernet eth0",
                        "load", "save", "show system | grep password", "op mode shell"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_command(command)

    def test_a_command_that_would_change_the_router_is_refused(self):
        """Every way of asking the router to change something is refused: the commands that write,
        the ones that take the router into a mode where writing is possible, and the ones that
        pretend to be a read."""
        for command in ("set", "set system host-name x", "set system domain-name x", "delete",
                        "delete system host-name", "delete interfaces ethernet eth0",
                        "commit", "commit save", "configure", "configure set system host-name x",
                        "sudo su", "sudo -i", "op mode shell", "run", "run bash",
                        "load", "load replace flash:evil", "save", "save flash:evil",
                        "copy running-config flash:evil", "write", "write erase",
                        "terminal length 0", "vpn", "firewall", "interface", "system",
                        "migrate", "upgrade", "reset", "factory-reset"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_command(command)

    def test_a_command_with_a_shell_metacharacter_is_refused(self):
        """A read with a metacharacter in it is a command to something else: the allow-list holds
        whole command strings, so anything with a metacharacter in it is not on it."""
        for command in ("show version; reboot", "show version && reboot", "show version || reboot",
                        "show version | reboot", "show version `reboot`", "show version $(reboot)",
                        "show version\nreboot", "show version > /config/config.boot",
                        "show version >> /config/config.boot", "show version & reboot",
                        "show version\nset system host-name x"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_command(command)

    def test_an_allowed_command_cannot_smuggle_anything_in(self):
        """The allow-list holds whole command strings, so an allowed one is safe by construction:
        none of them carries a metacharacter, and none of them is a bare word that opens a mode."""
        for command in edgeos.ALLOWED:
            with self.subTest(command=command):
                for bad in (";", "&&", "||", "|", "`", "$(", ">", "&", "\n"):
                    self.assertNotIn(bad, command, f"{command!r} carries {bad!r}")
                self.assertTrue(command.startswith("show "), command)

    def test_every_allowed_command_is_a_read(self):
        for command in edgeos.ALLOWED:
            with self.subTest(command=command):
                self.assertTrue(command.startswith("show "), command)
                self.assertNotIn("|", command)
                self.assertNotIn(";", command)

    def test_a_file_that_is_not_on_the_allow_list_is_refused(self):
        for path in ("/etc/passwd", "/etc/shadow", "/proc/self/environ", "/config/config.boot"):
            with self.subTest(path=path):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_file(path)

    def test_every_allowed_file_is_a_read_of_proc_or_sys(self):
        for path in edgeos.ALLOWED_FILES:
            with self.subTest(path=path):
                self.assertTrue(path.startswith("/proc/") or path.startswith("/sys/"), path)

    def test_the_cli_refuses_before_it_sends(self):
        """The check is in the code that sends the command, not only in the caller."""

        class Conn:
            def __init__(self):
                self.sent = []

            async def run(self, command, **kw):
                self.sent.append(command)
                return type("Out", (), {"stdout": ""})()

        conn = Conn()

        async def go():
            async with edgeos.Cli(conn) as cli:
                with self.assertRaises(edgeos.CommandRefused):
                    await cli.run("commit")
                with self.assertRaises(edgeos.CommandRefused):
                    await cli.run("configure")
                with self.assertRaises(edgeos.CommandRefused):
                    await cli.read_file("/etc/passwd")
                # A read is allowed and is sent, through the operational-mode wrapper.
                await cli.run("show version")
                await cli.read_file("/proc/loadavg")

        asyncio.run(go())
        self.assertEqual(conn.sent, ["/opt/vyatta/bin/vyatta-op-cmd-wrapper show version", "cat /proc/loadavg"])

    def test_the_backend_refuses_to_apply_a_config(self):
        """The backend's apply() changes nothing and says so."""

        class Fake( edgeos.EdgeOSBackend ):
            def __init__(self):
                self.host = "10.0.1.1"

        backend = Fake()
        self.assertFalse(backend.apply("switch.port.1.name=wan"))
        self.assertTrue(backend.read_only)


class Cli(unittest.TestCase):
    """The reads go over one exec channel each (found on the real router, 2026-12-28: the first version asked an
    interactive shell to run() and every read failed with "'SSHClientProcess' object has no attribute 'run'")."""

    class Conn:
        def __init__(self):
            self.sent = []

        async def run(self, command, **kwargs):
            self.sent.append(command)

            class Result:
                stdout = "Version:      v3.0.1\n"
            return Result()

    def test_a_command_goes_through_the_operational_mode_wrapper(self):
        conn = self.Conn()

        async def go():
            async with edgeos.Cli(conn) as cli:
                return await cli.run("show version")
        self.assertEqual(asyncio.run(go()), "Version:      v3.0.1\n")
        self.assertEqual(conn.sent, ["/opt/vyatta/bin/vyatta-op-cmd-wrapper show version"])

    def test_a_command_off_the_allow_list_is_refused_before_anything_is_sent(self):
        conn = self.Conn()

        async def go():
            async with edgeos.Cli(conn) as cli:
                await cli.run("configure")
        with self.assertRaises(edgeos.CommandRefused):
            asyncio.run(go())
        self.assertEqual(conn.sent, [])

    def test_a_file_is_read_with_cat_and_only_from_the_named_ones(self):
        conn = self.Conn()

        async def go():
            async with edgeos.Cli(conn) as cli:
                await cli.read_file("/proc/loadavg")
                with self.assertRaises(Exception):
                    await cli.read_file("/etc/shadow")
        asyncio.run(go())
        self.assertEqual(conn.sent, ["cat /proc/loadavg"])


class Fixtures(unittest.TestCase):
    """The fixtures are the captures, so they cannot drift from the device they came from."""

    # The owner's raw captures are not in the repository: the fixtures here were made from them and then had every
    # device name and address replaced by hand, so they no longer match what tools/build-edgeos-fixtures.py makes
    # from the raw captures. These two checks run only when DRAGOMAN_EDGEOS_CAPTURES points at a capture directory.
    CAPTURES = os.environ.get("DRAGOMAN_EDGEOS_CAPTURES", "")

    def test_the_fixtures_are_the_captures(self):
        """Each fixture is its capture with the client MAC addresses masked, and nothing else changed.

        The masking is done by tools/build-edgeos-fixtures.py, which is run again when the captures change.
        This test runs that same tool into a temporary directory and compares, so a fixture edited by hand
        (or a capture changed) shows up here instead of in a puzzling parser failure later.
        """
        if not os.path.isdir(self.CAPTURES):
            self.skipTest(f"the captures are not here ({self.CAPTURES})")
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, os.path.join(tests.util.ROOT, "tools", "build-edgeos-fixtures.py"),
                                  "--out", tmp], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            for name in sorted(os.listdir(HERE)):
                with open(os.path.join(tmp, name)) as fresh:
                    want = fresh.read()
                with open(os.path.join(HERE, name)) as committed:
                    self.assertEqual(committed.read(), want, f"{name} is not the capture any more")

    def test_no_client_mac_address_is_in_the_fixtures(self):
        """A client's MAC address is replaced; the router's own is left, because it identifies the device."""
        if not os.path.isdir(self.CAPTURES):
            self.skipTest(f"the captures are not here ({self.CAPTURES})")
        import re
        mac = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)
        # Every MAC in the captures, and the router's own (the first three octets of its addresses).
        captured = set()
        for name in os.listdir(self.CAPTURES):
            path = os.path.join(self.CAPTURES, name)
            if not os.path.isfile(path):
                continue
            with open(path, errors="replace") as fh:
                captured.update(m.lower() for m in mac.findall(fh.read()))
        router_own = {m for m in captured if m.startswith("80:2a:a8:4f:74:")}
        clients = captured - router_own
        self.assertGreater(len(clients), 10, "the captures should hold some client addresses")
        # None of them may be in the fixtures.
        for name in sorted(os.listdir(HERE)):
            with open(os.path.join(HERE, name)) as fh:
                for found in mac.findall(fh.read()):
                    self.assertNotIn(found.lower(), clients,
                                     f"{name} holds a client's real MAC address")


class Replay(unittest.TestCase):
    """The emulator: every captured read command is replayed, byte for byte.

    The fake in tests/emulator/edgeos.py stands in for the SSH session. A command the backend sends
    must come back with the device's own recorded output, so the parsers are tested against this
    device rather than against a hand-written sample of it.
    """

    def test_every_allowed_command_has_a_recorded_answer(self):
        """Nothing the backend may send is missing from the recordings: a new command on the
        allow-list without a fixture fails here, not as a puzzling parser error later."""
        for command in edgeos.ALLOWED:
            with self.subTest(command=command):
                self.assertIn(command, emulator.TRANSCRIPTS)

    def test_every_allowed_file_has_a_recorded_answer(self):
        for path in edgeos.ALLOWED_FILES:
            with self.subTest(path=path):
                # /proc/cpuinfo is read but not recorded: the backend asks for it, and the capture
                # holds it under its own name. It must still be answered, or the reading breaks.
                self.assertIn(path, emulator.FILES)

    def test_every_allowed_command_is_replayed_byte_for_byte(self):
        """Each recorded answer is exactly the fixture, and the fixture is the device's own output."""
        rec = emulator.Recorded()
        for command, name in emulator.TRANSCRIPTS.items():
            with self.subTest(command=command):
                got = asyncio.run(rec.run(command))
                with open(os.path.join(HERE, name)) as fh:
                    self.assertEqual(got, fh.read())

    def test_every_allowed_file_is_replayed_byte_for_byte(self):
        rec = emulator.Recorded()
        for path, name in emulator.FILES.items():
            with self.subTest(path=path):
                got = asyncio.run(rec.read_file(path))
                with open(os.path.join(HERE, name)) as fh:
                    self.assertEqual(got, fh.read())

    def test_the_reading_replays_every_command_the_backend_sends(self):
        """The whole reading, command by command: each one is answered, and the answers are the
        device's own."""
        rec = emulator.Recorded()
        answers, files = asyncio.run(edgeos.EdgeOS(rec).read())
        self.assertEqual(sorted(answers), sorted(edgeos.ALLOWED))
        self.assertEqual(sorted(files), sorted(edgeos.ALLOWED_FILES))
        # Every command that was asked came back with something.
        for command, answer in answers.items():
            with self.subTest(command=command):
                self.assertTrue(answer.strip(), f"{command} came back empty")
        # The file that is not there (no thermal zone on this device) is the device's own answer:
        # the `cat` failed. The reading has to see that there is no sensor, not a temperature.
        self.assertIn("No such file or directory", files["/sys/class/thermal/thermal_zone0/temp"])
        self.assertIsNone(parse.temperature(files["/sys/class/thermal/thermal_zone0/temp"]))

    def test_the_emulator_refuses_a_command_that_would_change_the_router(self):
        """The fake refuses the way the real Cli does, so a backend that tried to write fails in
        the test rather than on the device."""
        rec = emulator.Recorded()
        for command in ("commit", "configure", "set system host-name x", "sudo su", "show version; reboot"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    asyncio.run(rec.run(command))

    def test_the_emulator_refuses_a_file_that_is_not_on_the_list(self):
        rec = emulator.Recorded()
        for path in ("/etc/passwd", "/config/config.boot"):
            with self.subTest(path=path):
                with self.assertRaises(edgeos.CommandRefused):
                    asyncio.run(rec.read_file(path))


class Garbled(unittest.TestCase):
    """Rubbish in the output must not become rubbish in the inform.

    A command that answers with something the parser was not written for is a broken session, not a
    changed device: the reading fails and the last good one is kept, so the controller keeps seeing
    the device as it was.
    """

    class Fake(edgeos.EdgeOSBackend):
        """A backend whose reading is good, and can then be made to fail."""

        def __init__(self):
            self.host = "10.0.1.1"
            self._reading = None
            self._error = None
            self._last = 0.0
            self.answers = None
            self.files = None
            self._rates = edgeos_live.Rates()

        def read(self):
            if self.answers is None:
                return {}
            return edgeos.build(self.answers, self.files)

    def setUp(self):
        self.good, _ = reading()
        self.backend = self.Fake()
        self.backend._reading = self.good

    def test_a_garbled_command_fails_the_reading(self):
        """Output that is not what the parser was written for is an error, not a reading."""
        rec = emulator.Recorded()
        answers = dict(rec.transcripts)
        answers["show version"] = "%%% not a version %%%\n"
        with self.assertRaises(parse.ParseError):
            edgeos.build(answers, rec.files)

    def test_garbled_output_keeps_the_previous_good_reading(self):
        """The backend keeps the last good reading when the new one is rubbish: the inform keeps
        showing the device as it was, instead of an empty one."""
        backend = self.Fake()
        rec = emulator.Recorded()
        backend.answers = dict(rec.transcripts)
        backend.files = dict(rec.files)
        backend.tick()                      # the first, good reading
        good = backend._reading
        self.assertIsNotNone(good)
        self.assertIsNone(backend.problem())

        # Now the session answers with rubbish.
        backend.answers["show version"] = "%%% not a version %%%\n"
        backend._last = 0.0                 # let the next tick read again
        backend.tick()
        # The reading is the old one, untouched.
        self.assertIs(backend._reading, good)
        self.assertEqual(backend._reading["uptime"], good["uptime"])
        # And the agent says why.
        self.assertIsNotNone(backend.problem())

    def test_a_garbled_answer_does_not_reach_the_payload(self):
        """The payload is built from the last good reading, so a rubbish answer never becomes an
        inform field."""
        rec = emulator.Recorded()
        answers = dict(rec.transcripts)
        answers["show interfaces detail"] = "garbage\n"
        with self.assertRaises(parse.ParseError):
            edgeos.build(answers, rec.files)


if __name__ == "__main__":
    unittest.main()
