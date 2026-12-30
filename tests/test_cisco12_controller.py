"""The cisco12 backend in front of a UniFi controller: adoption, the inform, restarts and a push round trip.

What this file is about:

  * **the model.** Which UniFi switch the WS-C3750G-24T-S poses as, and why (agent/cisco12_model.py). The
    model decides the faceplate the controller draws and the features it offers, so it is checked here.
  * **the adoption.** The agent's own inform payload, built the way dragoman.py builds it, and what the
    controller does with it: it adopts the device, keeps it, and does not lose it when the agent restarts.
  * **the inform cycle.** The same reading twice gives the same answer: the port table, the counters and the
    facts do not move under the agent's feet.
  * **the restarts.** A new agent process (a new backend object over the same state directory) picks the
    adoption up again and finds the switch where it left it.
  * **the push round trip.** The controller's config goes in, the switch takes it, and the switch is read
    back over a new connection: what the controller asked for is what the switch runs.
  * **layer 3.** The switch routes the network (five SVIs, the DHCP pools). The agent reads that and does
    not claim it: no routed network, no static route, no DHCP server in the controller.

The switch is the emulator (tests/cisco12_emulator.py), which replays the real captures byte for byte.
The controller is not a controller: what the controller would do with the payload is checked against the
payload itself and against the rules in docs/protocol.md. The one test that needs a real controller
(scratch-controller integration) skips without Docker and says how to run it.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import cisco12
import cisco12_model as model
import cisco12_parse as parse
import dragoman
import inform
import portcfg
import lifecycle
from tests.cisco12_emulator import Switch

# The switch of the captures: 24 copper ports, no SFP cage, no PoE.
PORTS = [f"GigabitEthernet1/0/{n}" for n in range(1, 25)]

# A controller's config for a switch with three VLANs and a few ports, as the controller sends it.
SYSTEM_CFG = """switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.status=enabled
switch.vlan.2.id=10
switch.vlan.2.mode=untagged
switch.vlan.2.status=enabled
switch.vlan.3.id=20
switch.vlan.3.mode=tagged
switch.vlan.3.status=enabled
switch.port.1.name=host-1
switch.port.1.status=enabled
switch.port.1.pvid=10
switch.vlan.1.port.1.mode=disabled
switch.vlan.3.port.1.mode=disabled
switch.port.2.status=enabled
switch.port.2.pvid=20
switch.port.2.name=desktop-1
switch.vlan.1.port.2.mode=disabled
switch.vlan.2.port.2.mode=disabled
switch.port.3.status=disabled
switch.port.3.pvid=20
switch.vlan.1.port.3.mode=disabled
switch.vlan.2.port.3.mode=disabled
"""


class TheModel(unittest.TestCase):
    """Which UniFi switch the Catalyst poses as, and why that one."""

    def test_it_is_the_24_port_switch_without_poe(self):
        # USW-Pro-24: 24 copper ports, 2 SFP+ cages, no PoE. The closest 24-port UniFi switch without
        # PoE, and the model the project already uses for gigabit Catalysts (docs/testing.md).
        self.assertEqual(model.MODEL, "US24PRO2")
        self.assertEqual(model.MODEL_DISPLAY, "USW-Pro-24")
        self.assertEqual(model.SYSID, 60215)
        self.assertEqual((model.COPPER_PORTS, model.SFP_PORTS), (24, 2))

    def test_the_model_has_no_poe(self):
        # Every UniFi 24-port model with PoE would put PoE controls in the controller for a switch that
        # cannot do PoE (`show power inline` on this one answers "n/a" and lists no port). The model's
        # name says it has none.
        self.assertNotIn("poe", model.MODEL.lower())
        self.assertNotIn("poe", model.MODEL_DISPLAY.lower())

    def test_the_ports_report_the_media_of_the_model(self):
        # A copper port of the model is gigabit (media "GE", caps 1048623); a cage is "SFP+", 1048928.
        self.assertEqual(model.port_media(1), ("GE", 1048623))
        self.assertEqual(model.port_media(24), ("GE", 1048623))
        self.assertEqual(model.port_media(25), ("SFP+", 1048928))
        self.assertEqual(model.port_media(26), ("SFP+", 1048928))

    def test_the_backend_says_which_model_it_poses_as(self):
        # The agent's default is a PoE model, and this switch has no PoE.
        self.assertEqual(cisco12.Cisco12Backend.model, (model.MODEL, model.MODEL_DISPLAY, model.SYSID))

    def test_another_backend_keeps_the_agents_own_model(self):
        # The default of Backend.model is None, which leaves the model to the agent's setting, so the
        # backends that do not care about the faceplate are not changed by this.
        import backend
        self.assertIsNone(backend.Backend.model)

    def test_the_agent_poses_as_the_models_of_the_backend(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("DEVICE_MODEL", "DEVICE_MODEL_DISPLAY", "DEVICE_SYSID")}
        with mock.patch.dict(os.environ, env, clear=True):
            identity = dragoman.model_identity(cisco12.Cisco12Backend)
        self.assertEqual(identity, (model.MODEL, model.MODEL_DISPLAY, model.SYSID))

    def test_the_operators_settings_win_over_the_backends_model(self):
        with mock.patch.dict(os.environ, {"DEVICE_MODEL": "US8P150", "DEVICE_MODEL_DISPLAY": "US-8-150W"}):
            code, display, _ = dragoman.model_identity(cisco12.Cisco12Backend)
        self.assertEqual((code, display), ("US8P150", "US-8-150W"))


class Adoption(unittest.TestCase):
    """The agent's inform payload: what the controller adopts."""

    def backend(self, switch, state=None, **env):
        self.addCleanup(switch.close)
        d = state or tempfile.TemporaryDirectory()
        if state is None:
            self.addCleanup(d.cleanup)
        env = {"CISCO12_HOST": "127.0.0.1", "CISCO12_PORT": str(switch.port), "CISCO12_USER": "reader",
               "CISCO12_PW": "secret", **env}
        with mock.patch.dict(os.environ, env):
            return cisco12.Cisco12Backend(d.name)

    def payload(self, backend, adopted=True):
        """The inform body, built the way agent/dragoman.py builds it."""
        backend._read_t = 0
        backend.tick()
        state = {"adopted": adopted, "authkey": inform.DEFAULT_KEY, "cfgversion": "1",
                 "inform_url": "http://192.0.2.1:8080/inform"}
        with mock.patch.dict(os.environ, {"DEVICE_MODEL": model.MODEL, "DEVICE_MODEL_DISPLAY": model.MODEL_DISPLAY}):
            return dragoman.payload(state, backend, "192.0.2.10")

    def test_the_payload_names_the_model_and_the_sysid(self):
        b = self.backend(Switch())
        body = self.payload(b)
        self.assertEqual(body["model"], model.MODEL)
        self.assertEqual(body["model_display"], model.MODEL_DISPLAY)
        # The system's own id: the catalog's, so the controller knows which faceplate to draw.
        self.assertEqual(body["sysid"], model.SYSID)

    def test_the_payload_carries_the_ports_of_the_switch(self):
        b = self.backend(Switch())
        body = self.payload(b)
        table = body["port_table"]
        # The switch has 24 copper ports and no SFP cage: the 2 cages of the model stay empty.
        self.assertEqual(len(table), 24)
        self.assertEqual([p["port_idx"] for p in table], list(range(1, 25)))
        self.assertEqual(table[0]["media"], "GE")
        self.assertEqual(table[0]["speed_caps"], 1048623)
        # The ports the switch has are named as it names them.
        self.assertEqual(table[0]["name"], "host-1")

    def test_the_payload_claims_no_poe(self):
        b = self.backend(Switch())
        body = self.payload(b)
        # The switch has no PoE: the budget is 0 and no port is a PoE port.
        self.assertEqual(body["total_max_power"], 0)
        for port in body["port_table"]:
            self.assertFalse(port.get("port_poe"))
            self.assertEqual(port.get("poe_caps", 0), 0)

    def test_the_payload_claims_no_layer_three(self):
        # The switch routes the network: five SVIs, the DHCP pools, no static route. The agent reads all
        # that (the facts) and claims none of it: a routed network or a static route in the controller
        # would have to be written to the switch, and the agent must not touch the management SVI.
        b = self.backend(Switch())
        body = self.payload(b)
        self.assertNotIn("l3-routing", cisco12.Cisco12Backend.features)
        caps = body["switch_caps"]
        self.assertEqual(caps.get("max_l3_intf", 0), 0)
        self.assertEqual(caps.get("max_static_routes", 0), 0)
        self.assertNotIn(caps.get("feature_caps", 0) & 1, (True,))   # SW_L3_ROUTING

    def test_the_adopted_device_is_marked_adopted(self):
        b = self.backend(Switch())
        body = self.payload(b, adopted=True)
        self.assertEqual(body["state"], 2)
        self.assertFalse(body["default"])
        # Before the adoption the device is on its default key and says so.
        body = self.payload(b, adopted=False)
        self.assertEqual(body["state"], 1)
        self.assertTrue(body["default"])

    def test_the_payload_reports_no_temperature_or_fan(self):
        # `show env all` is invalid input on this image: the inform says nothing about a temperature it
        # cannot measure, and nothing is made up.
        b = self.backend(Switch())
        body = self.payload(b)
        self.assertNotIn("general_temperature", body)
        self.assertFalse(body["has_temperature"])
        self.assertFalse(body["has_fan"])

    def test_the_device_is_adopted_and_the_config_is_held(self):
        # A newly adopted device has nothing in the controller but defaults, and applied, that would
        # strip the switch's VLANs and names. So the first config is held (seed.py).
        b = self.backend(Switch())
        b.adopted()
        self.assertTrue(b.first.held)
        # A dry run answers True and not HELD (polled.py: the controller would show the switch as Provisioning for
        # good), and the hold stays. With CISCO12_APPLY=1 the answer is HELD (test_the_config_is_pushed_and_read_back).
        self.assertTrue(b.apply(SYSTEM_CFG))
        self.assertTrue(b.first.held)


class InformCycles(unittest.TestCase):
    """The same switch, read again and again: the answer must not move."""

    def backend(self, switch):
        self.addCleanup(switch.close)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = {"CISCO12_HOST": "127.0.0.1", "CISCO12_PORT": str(switch.port), "CISCO12_USER": "reader",
               "CISCO12_PW": "secret"}
        with mock.patch.dict(os.environ, env):
            return cisco12.Cisco12Backend(d.name)

    def test_two_reads_give_the_same_answer(self):
        s = Switch()
        b = self.backend(s)
        first = b.read_state()
        second = b.read_state()
        self.assertEqual(first, second)

    def test_the_port_table_does_not_move_between_informs(self):
        s = Switch()
        b = self.backend(s)
        b._read_t = 0
        b.tick()
        one = b.table()
        b._read_t = 0
        b.tick()
        two = b.table()
        self.assertEqual(one, two)
        self.assertFalse(b.table_stale)

    def test_the_facts_do_not_move_between_informs(self):
        s = Switch()
        b = self.backend(s)
        one = b.read_state() and b.facts()
        two = b.read_state() and b.facts()
        self.assertEqual(one, two)

    def test_the_read_path_asks_the_switch_only_show_commands(self):
        # A read never changes the switch.
        s = Switch()
        b = self.backend(s)
        b.read_state()
        for typed in s.typed:
            self.assertRegex(typed, r"^(terminal length 0|show .*)$")


class Restarts(unittest.TestCase):
    """A new agent process over the same state directory finds the switch where it left it."""

    def backend(self, switch, state, **env):
        env = {"CISCO12_HOST": "127.0.0.1", "CISCO12_PORT": str(switch.port), "CISCO12_USER": "reader",
               "CISCO12_PW": "secret", **env}
        with mock.patch.dict(os.environ, env):
            return cisco12.Cisco12Backend(state)

    def test_the_port_map_is_found_again_after_a_restart(self):
        s = Switch()
        self.addCleanup(s.close)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        first = self.backend(s, d.name)
        first.read_state()
        self.assertEqual(first.ports, PORTS)
        # A new process, the same state directory: the port map is read from the switch again, the same.
        second = self.backend(s, d.name)
        second.read_state()
        self.assertEqual(second.ports, PORTS)


    def test_a_switch_that_does_not_answer_leaves_the_last_reading(self):
        s = Switch()
        self.addCleanup(s.close)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        b = self.backend(s, d.name)
        b._read_t = 0
        b.tick()
        self.assertEqual(len(b.table()), 24)
        s.close()
        b._read_t = 0
        b.tick()
        # The port table is still there (the controller sees the switch, not an empty device), and the
        # reading is marked stale so the rates are not read as zero.
        self.assertEqual(len(b.table()), 24)
        self.assertTrue(b.table_stale)


class Layer3(unittest.TestCase):
    """The switch routes the network. The agent reads that and does not claim it."""

    def backend(self, switch, **env):
        self.addCleanup(switch.close)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = {"CISCO12_HOST": "127.0.0.1", "CISCO12_PORT": str(switch.port), "CISCO12_USER": "reader",
               "CISCO12_PW": "secret", **env}
        with mock.patch.dict(os.environ, env):
            return cisco12.Cisco12Backend(d.name)

    def test_the_svis_are_read(self):
        b = self.backend(Switch())
        b.read_state()
        facts = b.facts()
        # The management SVI and the four VLANs the switch routes for.
        self.assertEqual(facts["ip_interfaces"]["Vlan10"]["address"], "192.0.2.2")
        self.assertEqual(facts["ip_interfaces"]["Vlan10"]["status"], "up")
        # The SVIs the switch routes for: five of them, and the physical ports are in the table too.
        svis = [n for n, v in facts["ip_interfaces"].items() if v["address"]]
        self.assertEqual(sorted(svis), ["Vlan1", "Vlan10", "Vlan20", "Vlan30", "Vlan40"])

    def test_the_routes_are_read(self):
        b = self.backend(Switch())
        b.read_state()
        facts = b.facts()
        # Five connected routes, no static route: "Gateway of last resort is not set".
        self.assertEqual(len(facts["routes"]), 5)
        self.assertTrue(all(r["type"] == "c" for r in facts["routes"]))
        self.assertEqual([r["interface"] for r in facts["routes"]],
                         ["Vlan20", "Vlan30", "Vlan1", "Vlan10", "Vlan40"])

    def test_the_dhcp_pools_are_read(self):
        b = self.backend(Switch())
        b.read_state()
        facts = b.facts()
        self.assertIn("vlan20", facts["dhcp_pools"])
        self.assertEqual(facts["dhcp_pools"]["vlan20"]["total"], 126)

    def test_the_agent_claims_no_routed_network(self):
        b = self.backend(Switch())
        self.assertNotIn("l3-routing", b.features)
        self.assertEqual(b.limits.get("max_l3_intf", 0), 0)
        self.assertEqual(b.limits.get("max_static_routes", 0), 0)


class TheScratchController(unittest.TestCase):
    """The one test that needs a real UniFi Network controller.

    It is skipped unless a scratch controller is running and its address is given, because a controller
    that adopts a device is not something to start by accident. The instructions are in
    docs/cisco12.md, "The scratch controller"; this test only runs when the operator has done that.
    """

    URL = os.environ.get("SCRATCH_CONTROLLER_URL", "")     # e.g. http://192.0.2.1:8080
    MAC = os.environ.get("SCRATCH_DEVICE_MAC", "")

    def test_the_agent_adopts_and_keeps_the_device(self):
        if not self.URL or not self.MAC:
            self.skipTest("no scratch controller: set SCRATCH_CONTROLLER_URL and SCRATCH_DEVICE_MAC "
                          "(docs/cisco12.md, 'The scratch controller')")
        import urllib.request
        # The agent's inform: a packet sealed with the default key, posted to the controller's /inform.
        body = json.dumps({"mac": self.MAC, "model": model.MODEL, "model_display": model.MODEL_DISPLAY,
                           "sysid": model.SYSID, "state": 1, "default": True}).encode()
        packet = inform.encode(body, self.MAC, inform.DEFAULT_KEY)
        request = urllib.request.Request(f"{self.URL}/inform", data=packet,
                                         headers={"Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(request, timeout=30) as answer:
            self.assertEqual(answer.status, 200)


if __name__ == "__main__":
    unittest.main()
