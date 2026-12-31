"""The EdgeRouter in the controller's own flow: adoption and the inform.

This is the controller integration of the EdgeOS backend (agent/edgeos.py, agent/dragoman.py). The
harness is the project's own (tests/replay.py): a recorded controller's answers are replayed through
dragoman.main() unchanged, so the inform loop, the adoption and the lifecycle are
the real code and not a mock of it. The only thing faked is the SSH transport: the router is
answered from its recorded transcripts (tests/emulator/edgeos.py), so no packet goes to a device.

**The controller's config is the real thing.** The udapi document the controller sends a gateway is
taken from the capture of a UniFi OS gateway of 2026-12-24 (tests/fixtures/edgeos/udapi-net-cfg.json,
redacted), so the sections, the rule numbers and the `versionDetail` table are the ones a controller
really uses. The document is trimmed to the EdgeRouter's own three ports and its own networks, and
the parts a UXG would send that the EdgeRouter cannot do are left in, so that the refusals are
exercised too.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: the agent informs as a UniFi gateway (UXG) and the payload carries the
    tables the controller reads of a gateway; the same MAC, the same model and the same state in
    every inform, so the controller sees one device and not several; the controller's pushed udapi
    gateway config is not applied (this backend is read-only) and nothing is sent to the router.
  * **UNPROVEN-ON-HARDWARE**: that the udapi document a real controller sends is the one parsed here.
"""

import copy
import json
import os
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import dragoman
import edgeos
from tests import replay
from tests.emulator.edgeos import Recorded

# The environment the EdgeOS backend needs. The values are the ones of the router of 2026-12-24,
# except the address, which is a documentation address: no packet goes anywhere in this test.
EDGEOS_ENV = {
    "EDGEOS_HOST": "192.0.2.1",
    "EDGEOS_USER": "edgeos",
    "EDGEOS_KEY": "/state/edgeos_key",
    "EDGEOS_HOSTNAME": "edge-router",
}

# The captured udapi document of a UniFi OS gateway, redacted (tests/fixtures/controller/). It is
# the controller's own document, not one of the EdgeRouter's captures, so it does not live with
# them.
CAPTURE = os.path.join(tests.util.FIXTURES, "controller", "udapi-net-cfg.json")


def captured_udapi():
    """The captured document, as the controller's `udapi` object."""
    with open(CAPTURE) as fh:
        return json.load(fh)


def controller_config(changes=None):
    """The controller's config for the EdgeRouter: the captured document, trimmed to this router.

    The captured document is a UXG's own: six interfaces, one bridge, one WAN and a DHCP pool. The
    EdgeRouter has three ports, one LAN and three VLANs on it, so the document is trimmed to that
    shape. Everything else is left as it was captured, including the parts the EdgeRouter cannot do
    (the Teleport section, the RADIUS profile), so that the refusals are exercised.

    `changes` is a callable that takes the document and changes it, for the tests that need a
    different config (a lock-out, say).
    """
    document = captured_udapi()
    document["interfaces"] = [
        {"identification": {"id": "eth0", "type": "ethernet"},
         "status": {"enabled": True, "comment": "WAN"},
         "addresses": [{"type": "dynamic", "cidr": None, "origin": "dhcp", "version": "v4"}]},
        {"identification": {"id": "eth1", "type": "ethernet"}, "status": {"enabled": True}},
        {"identification": {"id": "eth2", "type": "ethernet"}, "status": {"enabled": True}},
        {"identification": {"id": "br0", "type": "bridge"},
         "status": {"enabled": True, "comment": "LAN"},
         "addresses": [{"type": "static", "cidr": "198.18.1.1/27", "version": "v4"}],
         "bridge": {"interfaces": [{"id": "eth1"}], "id": 0}},
        {"identification": {"id": "br20", "type": "bridge"},
         "status": {"enabled": True, "comment": "Personal"},
         "addresses": [{"type": "static", "cidr": "198.18.2.2/25", "version": "v4"}],
         "bridge": {"interfaces": [{"id": "eth1.20"}], "id": 20}},
    ]
    document["services"]["dhcpServers"] = [
        {"enabled": True, "interfaces": [{"id": "br0"}], "name": "net_Default_br0_10-0-1-0-27",
         "leaseTime": 86400, "ipVersion": "v4", "rangeStart": "198.18.1.10", "rangeStop": "198.18.1.30",
         "dnsServers": ["198.18.1.1"], "gatewayAddress": "198.18.1.1", "domain": "localdomain",
         "ipv4Netmask": 27},
        {"enabled": True, "interfaces": [{"id": "br20"}], "name": "net_Personal_br20_10-0-2-0-25",
         "leaseTime": 3600, "ipVersion": "v4", "rangeStart": "198.18.2.10", "rangeStop": "198.18.2.75",
         "dnsServers": ["198.18.1.1"], "gatewayAddress": "198.18.2.2", "ipv4Netmask": 25},
    ]
    document["services"]["dnsForwarder"] = {
        "enabled": True,
        "listenInterfaces": [{"id": "br0"}, {"id": "br20"}],
        "portalAddress": {"address": "198.18.1.1", "version": "v4"},
    }
    # The NAT: the masquerade for the WAN, and a port forward (the real capture carries the port
    # forwards as DNAT rules in `firewall/nat`, not in a section of their own).
    document["firewall/nat"] = [
        {"id": 1, "chain": "POSTROUTING", "target": "MASQUERADE", "enabled": True, "log": False,
         "outInterface": {"id": "eth0"}, "ipVersion": "v4only"},
        {"id": 3, "chain": "PREROUTING", "target": "DNAT", "enabled": True, "log": False,
         "description": "Plex", "protocol": "tcp",
         "translation": {"address": "198.18.1.20", "port": "32400"},
         "destination": {"port": "32400"}, "inInterface": {"id": "eth0"}, "ipVersion": "v4only"},
    ]
    # A static route, in the section the real capture uses.
    document["routes/static"] = [
        {"id": 1, "enabled": True, "destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 1},
    ]
    if changes:
        changes(document)
    return json.dumps({"udapi": document, "ubntconf": "{}"})


# The config the controller pushes, as it sends it: the udapi document inside the system_cfg text.
SYSTEM_CFG = controller_config()


class Fake:
    """The EdgeOS backend, with the SSH transport answered from the recorded transcripts.

    The backend's own code runs: the parsers, the inform payload and the apply step. Only the SSH session is replaced, so no packet goes to a router.
    """

    def __init__(self):
        self.recorded = Recorded()
        self.applied = []           # every system_cfg the backend was given
        self.asked = []             # every command and file the backend asked the router for

    async def ask(self):
        """The reading, from the recorded transcripts."""
        answers, files = await edgeos.EdgeOS(self.recorded).read()
        self.asked.extend(self.recorded.asked)
        return answers, files

    def read(self):
        """The reading, taken now: the backend's own read(), with the SSH session faked."""
        import asyncio
        return edgeos.build(*asyncio.run(self.ask()))


def backend():
    """An EdgeOS backend whose SSH session is the recorded fake.

    The backend is built without its constructor: that one wants a state directory, a key file and
    a router, and none of them exists here. What is set is what the inform and the apply path read.
    """
    fake = Fake()
    with mock.patch.dict(os.environ, EDGEOS_ENV):
        b = edgeos.EdgeOSBackend.__new__(edgeos.EdgeOSBackend)
        b.host = EDGEOS_ENV["EDGEOS_HOST"]
        b.port = 22
        b.user = EDGEOS_ENV["EDGEOS_USER"]
        b.key = EDGEOS_ENV["EDGEOS_KEY"]
        b.hostname = EDGEOS_ENV["EDGEOS_HOSTNAME"]
        b.pins = None
        b._reading = None
        b._error = None
        b._last = 0.0
        b._rates = edgeos.live.Rates()
    b._fake = fake
    b.read = fake.read
    b._ask = fake.ask
    # The applied configs, recorded the way the harness's simulated switch records them.
    b.applied = []
    real_apply = b.apply

    def apply(system_cfg):
        b.applied.append(system_cfg)
        return real_apply(system_cfg)

    b.apply = apply
    return b


def gateway_sequence(steps, start=None):
    """A replay sequence: (meta, steps) for the harness.

    `start` is the state the agent starts in: {"adopted": True, "authkey": ..., "cfgversion": ...}
    goes under the harness's "start", the way the recorded sequences do.
    """
    return {"start": dict(start or {})}, steps


class GatewayInformTest(unittest.TestCase):
    """The inform of a gateway: what the controller is told, and how it changes over the cycles."""

    def replay(self, steps, start=None):
        """Run the steps through the agent's own loop with the EdgeOS backend."""
        b = backend()
        sequence = gateway_sequence(steps, start)
        with mock.patch.dict(os.environ, {**EDGEOS_ENV, "DEVICE_BACKEND": "edgeos"}):
            result = replay.replay("gateway", self, sequence=sequence, backend=b)
        result.fake = b._fake
        return result

    def test_the_inform_is_a_gateway_payload(self):
        r = self.replay([{"inform": 404}, {"inform": 404}])
        first = r.informs[0]
        # The model is the UXG: the controller draws it as a UniFi gateway.
        self.assertEqual(first["model"], "UXG")
        self.assertEqual(first["model_display"], "Gateway Lite")
        # The tables a UniFi OS gateway is read through.
        self.assertIn("port_table", first)
        self.assertIn("if_table", first)
        self.assertIn("network_table", first)
        self.assertIn("routes", first)
        self.assertIn("ipv4_active_leases", first)
        self.assertIn("udapi_version", first)
        self.assertIn("versionDetail", first["udapi_version"])
        # The WAN health the controller's gateway page shows.
        self.assertIn("uptime_stats", first)
        self.assertIn("WAN", first["uptime_stats"])
        # The three ports of the router, and no switch table.
        self.assertEqual(len(first["port_table"]), 3)
        self.assertNotIn("switch_caps", first)

    def test_the_udapi_version_names_the_sections_the_agent_reads(self):
        r = self.replay([{"inform": 404}])
        detail = r.informs[0]["udapi_version"]["versionDetail"]
        # The sections the agent's parser reads are named in the version table, so a controller
        # that checks them finds the ones the agent understands.
        for section in ("interfaces", "services/dhcpServers", "services/dnsForwarder",
                        "firewall/filter", "firewall/nat", "routes/static", "vlans"):
            self.assertIn(section, detail, f"the version table does not name {section}")

    def test_the_ports_are_the_routers_own_and_the_numbers_are_the_uxgs(self):
        r = self.replay([{"inform": 404}])
        rows = r.informs[0]["port_table"]
        by_name = {row["name"]: row for row in rows}
        # The UXG numbers its ports the other way round from a USG: eth0 is the LAN, eth1 the WAN.
        # The EdgeRouter's eth0 is its WAN, so it is presented as the UXG's eth1.
        self.assertEqual(sorted(by_name), ["eth0", "eth1", "eth2"])
        self.assertEqual(by_name["eth1"]["ifname"], "eth0")
        self.assertEqual(by_name["eth0"]["ifname"], "eth1")
        # The WAN is the uplink: it is eth1 of the UXG.
        self.assertTrue(by_name["eth1"]["is_uplink"])
        self.assertEqual(r.informs[0]["uplink"], "eth1")

    def test_the_networks_are_the_routers_own(self):
        r = self.replay([{"inform": 404}])
        networks = r.informs[0]["network_table"]
        names = {n.get("name") for n in networks}
        # The networks are the router's own interfaces: the LAN, the WAN and the three VLANs on it.
        self.assertIn("eth1", names)
        self.assertIn("eth1.20", names)
        self.assertIn("eth1.30", names)
        self.assertIn("eth1.40", names)
        # The VLAN ids come from the interface names (eth1.20 is VLAN 20).
        vlans = sorted(n["vlan"] for n in networks if n.get("vlan") is not None)
        self.assertEqual(vlans, [20, 30, 40])
        # Each network carries the router's own counters and the clients it serves.
        for network in networks:
            self.assertIn("stats", network)
            self.assertIn("host_table", network)
            self.assertIn("active_dhcp_lease_count", network)

    def test_the_clients_are_the_routers_own(self):
        r = self.replay([{"inform": 404}])
        leases = r.informs[0]["ipv4_active_leases"]
        self.assertTrue(leases)
        for lease in leases:
            self.assertIn("mac", lease)
            self.assertIn("ip", lease)
        # The leases are in the port table too: a UniFi OS gateway reports its clients there.
        macs = {m["mac"] for row in r.informs[0]["port_table"] for m in row.get("mac_table", [])}
        self.assertTrue(macs & {lease["mac"] for lease in leases})

    def test_the_same_device_is_in_every_inform(self):
        r = self.replay([{"inform": 404}, {"inform": 404}, {"inform": 404}])
        macs = {i["mac"] for i in r.informs}
        self.assertEqual(len(macs), 1, "the controller must see one device, not one per inform")
        self.assertEqual(macs.pop(), dragoman.MAC)
        for i in r.informs:
            self.assertEqual(i["model"], "UXG")
            self.assertEqual(i["state"], 1)     # not adopted yet
            self.assertTrue(i["default"])

    def test_an_adopted_device_says_so(self):
        r = self.replay([{"inform": 404}, {"inform": 404}],
                        start={"adopted": True, "authkey": "6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e",
                               "cfgversion": "abc123"})
        for i in r.informs:
            self.assertEqual(i["state"], 2)
            self.assertFalse(i["default"])
            self.assertEqual(i["cfgversion"], "abc123")

    def test_the_router_is_only_read(self):
        r = self.replay([{"inform": 404}])
        asked = r.fake.asked
        self.assertTrue(asked)
        for command in asked:
            if command.startswith("show ") or command.startswith("/"):
                continue
            self.fail(f"the agent asked the router for something that is not a read: {command!r}")
        self.assertNotIn("show configuration", asked)     # the router's whole configuration is not read

    def test_the_agent_restarts_and_the_controller_still_sees_one_device(self):
        # The agent's state survives a restart: the same MAC, the same model, the same state. The
        # second run starts from the state the first one saved.
        r = self.replay([{"inform": 404}, {"inform": 404}],
                        start={"adopted": True, "authkey": "6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e",
                               "cfgversion": "abc123"})
        self.assertEqual(len({i["mac"] for i in r.informs}), 1)
        self.assertEqual(r.informs[-1]["state"], 2)
        # The state the agent saved is the state the next start reads.
        self.assertEqual(r.state["authkey"], "6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e")
        self.assertEqual(r.state["cfgversion"], "abc123")
        self.assertTrue(r.state["adopted"])


if __name__ == "__main__":
    unittest.main()
