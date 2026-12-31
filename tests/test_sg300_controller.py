"""The SG300 backend in the controller's own loop (docs/sg300.md, "In the controller").

What the controller sees of the switch: the identity it adopts, the port table it draws, the capabilities it
is offered, and what happens when the controller restarts or the agent does.

The switch is the emulator (tests/emulator/sg300.py), which answers as the recorded SG300-10PP on firmware
1.4.11.4 does. Nothing here has run against a real switch: every claim about the switch is EMULATED.

What these tests prove:

  * the backend adopts as a UniFi switch of its own shape (the model, the ten ports, the PoE ports, the
    capability bits the controller offers);
  * the inform is the same at every cycle: the port table does not wander and the capabilities do not
    change between two informs;
  * the agent never changes the switch: whatever the controller sends, only `show` commands go out;
  * a read is one login, and the PoE total is the switch's own figure.

The scratch controller (a real UniFi Network application in Docker) is a separate test, in
tests/test_sg300_lab.py, which skips when there is no Docker.
"""

import json
import os
import tempfile
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import capabilities
import dragoman
import portcfg
import sg300
from tests.emulator.sg300 import Sg300

KEY = "0" * 32
STATE = {"authkey": KEY, "cfgversion": "v1", "adopted": True, "inform_url": "http://192.0.2.1:8080/inform"}


class Backend:
    """The backend against the emulator, with the settings a test needs."""

    def __init__(self, testcase, switch, **env):
        testcase.addCleanup(switch.close)
        self.switch = switch
        self.dir = tempfile.TemporaryDirectory()
        testcase.addCleanup(self.dir.cleanup)
        self.env = {"SG300_HOST": "127.0.0.1", "SG300_PORT": str(switch.port), "SG300_USER": "reader",
                    "SG300_PW": "secret", "FIRST_PUSH": "apply", **env}
        with mock.patch.dict(os.environ, self.env):
            self.backend = sg300.Sg300Backend(self.dir.name)
        self.backend.state_dir = self.dir.name

    def restart(self, **env):
        """A new backend over the same state directory: what an agent restart looks like."""
        with mock.patch.dict(os.environ, {**self.env, **env}):
            b = sg300.Sg300Backend(self.dir.name)
        b.state_dir = self.dir.name
        return b


# --- the model the switch poses as ------------------------------------------------------------------------------

class Model(unittest.TestCase):
    """The UniFi model the backend draws as, and why that one."""

    def test_the_model_is_a_ten_port_poe_switch(self):
        # USLP8P is the USW Pro 8 PoE: eight PoE copper ports and two SFP+ cages, ten ports in all.
        b = Backend(self, Sg300())
        self.assertEqual(b.backend.model, ("USLP8P", "USW-Pro-8-PoE", 60762))

    def test_the_model_is_not_the_agents_default(self):
        # The default is a 24-port switch: an SG300-10PP has ten ports, so the backend says which model it is.
        self.assertNotEqual(Backend(self, Sg300()).backend.model[0], dragoman.MODEL)

    def test_the_model_follows_the_number_of_ports(self):
        # The controller refuses the port settings of a switch with more ports than its model has, so an SG300-28 or
        # an SG300-52 cannot pose as the ten-port model. The choice is discover.model_for()'s, as for the other backends.
        b = Backend(self, Sg300()).backend
        for count, code in ((8, "USL8LP"), (10, "USLP8P"), (28, "USPH24P"), (52, "US48PRO2")):
            b.ports = list(range(1, count + 1))
            self.assertEqual(b.model[0], code, f"{count} ports")

    def test_the_model_before_the_ports_are_known_is_the_ten_port_one(self):
        # SG300_PORTS=auto: the map is made at the first read, and until then the ten-port model of the SG300-10PP is used.
        b = Backend(self, Sg300()).backend
        b.ports = []
        self.assertEqual(b.model, ("USLP8P", "USW-Pro-8-PoE", 60762))

    def test_a_switch_with_more_ports_than_any_model_falls_back_to_the_agents_default(self):
        b = Backend(self, Sg300()).backend
        b.ports = list(range(1, 100))
        self.assertIsNone(b.model)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(dragoman.model_identity(b), (dragoman.MODEL, dragoman.MODEL_DISPLAY, dragoman.SYSID))

    def test_the_agent_poses_as_the_models_of_the_backend(self):
        switch = Sg300()
        b = Backend(self, switch)
        env = {k: v for k, v in os.environ.items()
               if k not in ("DEVICE_MODEL", "DEVICE_MODEL_DISPLAY", "DEVICE_SYSID")}
        with mock.patch.dict(os.environ, env, clear=True):
            code, display, sysid = dragoman.model_identity(b.backend)
        self.assertEqual((code, display, sysid), ("USLP8P", "USW-Pro-8-PoE", 60762))

    def test_the_operators_settings_are_the_operators_own(self):
        # DEVICE_MODEL set by the operator wins over the backend's own model.
        switch = Sg300()
        b = Backend(self, switch)
        with mock.patch.dict(os.environ, {"DEVICE_MODEL": "US8P150", "DEVICE_MODEL_DISPLAY": "US-8-150W"}):
            code, display, _ = dragoman.model_identity(b.backend)
        self.assertEqual((code, display), ("US8P150", "US-8-150W"))


# --- what the controller sees ------------------------------------------------------------------------------------

class Inform(unittest.TestCase):
    """The inform the controller gets: the identity, the ports, the capabilities."""

    def setUp(self):
        self.switch = Sg300()
        self.b = Backend(self, self.switch)
        self.backend = self.b.backend
        self.backend.tick()     # the first read: the table is empty until the switch has answered

    def payload(self):
        return dragoman.payload(dict(STATE), self.backend, "192.0.2.10")

    def test_the_inform_carries_the_model_and_the_sysid(self):
        msg = self.payload()
        self.assertEqual(msg["model"], "USLP8P")
        self.assertEqual(msg["model_display"], "USW-Pro-8-PoE")
        self.assertEqual(msg["sysid"], 60762)

    def test_the_inform_carries_the_ten_ports_of_the_switch(self):
        msg = self.payload()
        self.assertEqual([r["port_idx"] for r in msg["port_table"]], list(range(1, 11)))
        # The port names are the switch's own: the description of a port, or its own name when it has none.
        self.assertEqual([r["name"] for r in msg["port_table"]],
                         ["gi1", "AP A", "HostA", "Host B", "gi5", "gi6",
                          "Uplink to SW3750 Gi1/0/23", "gi8", "gi9", "gi10"])

    def test_the_inform_carries_the_poe_ports(self):
        msg = self.payload()
        # The switch has eight PoE ports (gi1..gi8); the other two are copper without power.
        poe = [r["port_idx"] for r in msg["port_table"] if r.get("port_poe")]
        self.assertEqual(poe, list(range(1, 9)))
        self.assertEqual(msg["total_max_power"], 62)

    def test_the_inform_carries_the_link_state_and_the_clients(self):
        msg = self.payload()
        rows = {r["port_idx"]: r for r in msg["port_table"]}
        # gi2 carries the access point and gi7 the uplink to the switch above: those two are up.
        self.assertTrue(rows[2]["up"])
        self.assertTrue(rows[7]["up"])
        self.assertFalse(rows[1]["up"])
        # The clients the switch learned are on the two ports that are up.
        self.assertTrue(rows[2]["mac_table"])
        self.assertTrue(rows[7]["mac_table"])
        # The access point's neighbour is in the topology, with the chassis MAC the controller draws from.
        self.assertEqual([n["local_port_idx"] for n in msg["lldp_table"]], [2])

    def test_the_inform_carries_the_switchs_own_uptime_and_cpu(self):
        msg = self.payload()
        self.assertEqual(msg["system-stats"]["cpu"], "53")
        self.assertEqual(int(msg["system-stats"]["uptime"]), 277 * 86400 + 16 * 3600 + 26 * 60 + 57)

    def test_the_capabilities_are_only_what_the_agent_does(self):
        caps = self.backend.capabilities()
        sw = caps["switch_caps"]
        # Read-only: the agent claims its own device login (fw_caps) and nothing it would have to change the switch for. In
        # particular not spanning tree, VLANs or IGMP snooping, which it neither writes nor (IGMP) reads.
        self.assertEqual(self.backend.features, frozenset({"device-ssh"}))
        self.assertEqual(caps["fw_caps"] & capabilities.FEATURES["device-ssh"][1], capabilities.FEATURES["device-ssh"][1])
        for field in ("feature_caps", "feature_caps2", "stp_caps", "storm_control_caps", "vlan_caps", "igmp_snoop_caps"):
            self.assertEqual(sw[field], 0, field)

    def test_the_capabilities_do_not_change_between_two_informs(self):
        first = self.backend.capabilities()
        self.backend.tick()
        self.assertEqual(first, self.backend.capabilities())


# --- the inform is the same at every cycle -------------------------------------------------------------------------

class Stable(unittest.TestCase):
    """The same switch, read again: the inform does not wander."""

    def setUp(self):
        self.switch = Sg300()
        self.b = Backend(self, self.switch)
        self.backend = self.b.backend
        self.backend.tick()     # the first read: the table is empty until the switch has answered

    def test_two_reads_give_the_same_table(self):
        first = self.backend.table()
        second = self.backend.table()
        self.assertEqual(len(first), 10)
        # The fields that do not change between two reads: the link, the counters, the clients.
        for a, b in zip(first, second):
            for key in ("port_idx", "name", "up", "enable", "speed", "full_duplex", "mac_table_count",
                        "rx_bytes", "tx_bytes"):
                self.assertEqual(a.get(key), b.get(key), f"port {a['port_idx']} {key}")

    def test_the_table_survives_several_inform_cycles(self):
        tables = []
        for _ in range(3):
            self.backend.tick()
            tables.append(self.backend.table())
        self.assertEqual(len(tables), 3)
        for row, first in zip(tables[0], tables[0]):
            self.assertEqual(row, first)
        self.assertEqual(tables[0], tables[1])
        self.assertEqual(tables[1], tables[2])

    def test_the_switch_that_stops_answering_keeps_the_last_table(self):
        self.backend.tick()
        self.assertEqual(len(self.backend.table()), 10)
        self.switch.close()      # the switch is gone
        self.backend.tick()
        # The table is still there: the controller keeps seeing the switch's last state, marked stale.
        self.assertEqual(len(self.backend.table()), 10)






# --- the controller's own commands -----------------------------------------------------------------------------------

class Commands(unittest.TestCase):
    """The one-off messages the controller sends to the device: a read-only backend does none of them."""

    def setUp(self):
        self.switch = Sg300()
        self.b = Backend(self, self.switch)
        self.backend = self.b.backend
        self.backend.tick()     # the first read: the table is empty until the switch has answered

    def test_reset_stats_sends_nothing(self):
        before = list(self.switch.typed)
        self.backend.clear_counters(3)
        self.backend.clear_counters(None)
        self.assertEqual(self.switch.typed, before)

    def test_the_restart_does_not_reload_the_switch(self):
        before = list(self.switch.typed)
        self.assertIs(self.backend.reboot({"reboot_type": "soft"}), False)
        self.assertEqual(self.switch.typed, before)

    def test_the_restart_does_not_reload_the_switch_whatever_the_settings_say(self):
        # SG300_ALLOW_RELOAD and SG300_APPLY were settings of the write path; a read-only backend ignores them.
        switch = Sg300()
        b = Backend(self, switch, SG300_ALLOW_RELOAD="1", SG300_APPLY="1")
        self.assertIs(b.backend.reboot({"reboot_type": "soft"}), False)
        self.assertEqual(switch.typed, [])

    def test_poe_and_power_cycle_send_nothing(self):
        before = list(self.switch.typed)
        self.assertIs(self.backend.set_poe_mode(2, "off"), False)
        self.backend.power_cycle(2)
        self.backend.port_recovery(2)
        self.assertEqual(self.switch.typed, before)

    def test_the_switch_is_cut_off_when_its_uplink_is_down(self):
        # The switch is managed in band: with the uplink down the agent cannot reach it either.
        switch = Sg300()
        b = Backend(self, switch, SG300_UPLINK="7")
        backend = b.backend
        backend.tick()
        self.assertIsNone(backend.cut_off())
        # The uplink port goes down: the switch is cut off from the controller.
        backend._rows = [dict(r, up=(r["port_idx"] != 7)) for r in backend.table()]
        self.assertIn("uplink port 7", backend.cut_off())


class Settings(unittest.TestCase):
    """The settings of the write path are gone, and the agent says so instead of ignoring them."""

    ENV = {"DEVICE_BACKEND": "sg300", "DEVICE_MAC": "74:83:c2:00:00:27", "INFORM_URL": "http://192.0.2.1:8080/inform",
           "SG300_HOST": "192.0.2.10", "SG300_USER": "reader", "SG300_PW": "secret"}

    def test_a_read_only_setup_passes(self):
        import settings
        self.assertEqual(settings.validate(self.ENV)[0], [])

    def test_a_setting_of_the_write_path_is_an_error(self):
        import settings
        for name in ("SG300_APPLY", "SG300_SAVE", "SG300_ROLLBACK", "SG300_OVERRIDE", "SG300_ALLOW_RELOAD",
                     "SG300_GUARD_NATIVE", "SG300_GUARD_PORTS", "SG300_WRITE_PORTS"):
            with self.subTest(name=name):
                errors = settings.validate({**self.ENV, name: "1"})[0]
                self.assertTrue(any(name in e for e in errors), errors)


# --- the agent never changes the switch ----------------------------------------------------------------------------

READS = ("show ", "terminal datadump", "login")


class ReadOnly(unittest.TestCase):
    """Whatever the controller says, nothing but a read reaches the switch."""

    def test_a_controller_config_that_differs_is_compared_and_not_sent(self):
        switch = Sg300()
        b = Backend(self, switch, SG300_APPLY="1").backend
        self.assertTrue(b.read_only)
        self.assertFalse(b.apply_enabled)
        b.tick()
        cfg = "".join(f"switch.port.{i}.opmode=switch\nswitch.port.{i}.name=Renamed {i}\n" for i in range(1, 11))
        b.apply(cfg)
        self.assertTrue(switch.typed)
        for command in switch.typed:
            self.assertTrue(command.startswith(READS), command)

    def test_push_is_not_a_path_of_this_backend(self):
        b = Backend(self, Sg300()).backend
        with self.assertRaises(AssertionError):
            b.push(None, None)

    def test_every_command_of_a_full_read_is_a_read(self):
        switch = Sg300()
        b = Backend(self, switch).backend
        b.read_state()
        b.read_config()
        self.assertTrue(switch.typed)
        for command in switch.typed:
            self.assertTrue(command.startswith(READS), command)
            self.assertTrue(sg300.READ.fullmatch(command) or command == "login", command)


class OneSession(unittest.TestCase):
    """A read opens one login, not one per port: the switch is slow to log in to (about 3 s between two)."""

    def test_a_read_after_the_first_is_one_session(self):
        switch = Sg300()
        b = Backend(self, switch).backend
        b.read_state()                       # SG300_PORTS=auto: the first read has to learn the ports
        first = switch.sessions
        self.assertLessEqual(first, 2)
        b.read_state()
        self.assertEqual(switch.sessions - first, 1)

    def test_with_the_ports_named_even_the_first_read_is_one_session(self):
        switch = Sg300()
        b = Backend(self, switch, SG300_PORTS="1-10").backend
        b.read_state()
        self.assertEqual(switch.sessions, 1)

    def test_the_error_counters_of_every_port_are_still_asked_for(self):
        switch = Sg300()
        b = Backend(self, switch, SG300_PORTS="1-10").backend
        b.read_state()
        asked = [c for c in switch.typed if c.startswith("show interfaces counters gigabitethernet")]
        self.assertEqual(asked, [f"show interfaces counters gigabitethernet {n}" for n in range(1, 11)])


class PoE(unittest.TestCase):
    """What the controller adds up of the ports' PoE is what the switch draws, not a multiple of it."""

    def test_the_ports_power_adds_up_to_the_switchs_own_figure(self):
        b = Backend(self, Sg300()).backend
        b.tick()
        status = b.poe_status()
        powered = {n: s for n, s in status.items() if s.get("powered")}
        self.assertTrue(powered)
        # The recorded switch draws 4 W, and one port (gi2, the access point) is on.
        self.assertEqual(round(sum(float(s["poe_power"]) for s in powered.values()), 2), 4.0)

    def test_two_powered_ports_share_the_figure(self):
        b = Backend(self, Sg300()).backend
        b.tick()
        b._poe[3]["powered"] = True
        status = b.poe_status()
        self.assertEqual([status[n]["poe_power"] for n in (2, 3)], ["2.00", "2.00"])
        self.assertNotIn("poe_power", status[1])

    def test_the_total_in_the_inform_is_the_switchs_own(self):
        b = Backend(self, Sg300()).backend
        b.tick()
        msg = dragoman.payload(dict(STATE), b, "192.0.2.10")
        self.assertEqual(msg["poe_power_used"], "4.00")


if __name__ == "__main__":
    unittest.main()
