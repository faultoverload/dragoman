"""Fixes from the go-live review (docs/cisco.md): policy removal through drift, DHCP snooping only with a real
trusted port, descriptions IOS can take, adoption with the factory login refused while applying, false drifts."""
import asyncio
import json
import logging
import os
import tempfile
import unittest
from unittest import mock

import asyncssh

from tests.test_drift import FakeIOS, running_config, VLANS, TRUNK_SHOWN, lab_cfg
from tests.test_cmdssh import Loop, ipv4_port
import cisco
import cisco_drift as drift
import devauth
import sshd

PORTS_12 = cisco.expand_ports("Te1/0/1-12")
TE1 = "TenGigabitEthernet1/0/1"
STORM_ON = ("\nswitch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=rate"
            "\nswitch.port.1.stormctrl.bcast=100\nswitch.port.1.isolation=enabled")


def render(cfg, uplink=None):
    return cisco.render(cisco.parse_cfg(cfg), PORTS_12, uplink=uplink)


class PolicyRemovalByDriftTest(unittest.TestCase):
    """The review's case: storm control and isolation on Te1/0/1, UniFi turns both off, the push breaks off (nothing
    recorded). The drift check must find the leftovers and its repair must remove them."""

    def setUp(self):
        on, _ = render(lab_cfg() + STORM_ON)
        self.off, _ = render(lab_cfg())
        blocks = {p: TRUNK_SHOWN for p in PORTS_12}
        blocks[TE1] = TRUNK_SHOWN + ["storm-control broadcast level pps 100", "switchport protected",
                                     "description stale"]
        self.running = running_config(blocks)
        self.sections = drift.parse_running(self.running)[1]
        self.assertIn("switchport protected", on[TE1])

    def test_leftover_policy_lines_are_drift(self):
        found = drift.diff(self.off, self.running, VLANS)
        self.assertIn("unwanted: storm-control broadcast level", found[TE1])
        self.assertIn("unwanted: switchport protected", found[TE1])

    def test_repair_removes_them(self):
        found = drift.diff(self.off, self.running, VLANS)
        cmds = cisco.commands(self.off, drift.repair_base(self.off, found, self.sections))
        self.assertIn(" no storm-control broadcast level", cmds)
        self.assertIn(" no switchport protected", cmds)
        # Removals come before the block itself is written.
        self.assertLess(cmds.index(" no switchport protected"), cmds.index(" no description"))

    def test_failed_repair_keeps_the_switch_lines_so_the_next_push_removes_them(self):
        found = drift.diff(self.off, self.running, VLANS)
        base = drift.repair_base(self.off, found, self.sections)
        rec = drift.merge_record(self.off, base, {TE1})
        self.assertIn("switchport protected", rec[TE1])
        self.assertIn(" no switchport protected", cisco.commands(self.off, rec))

    def test_ios_forms_are_not_removed(self):
        # IOS shows a percentage as 10.00 and a secure MAC dotted: the same setting, nothing to remove.
        want, _ = render(lab_cfg() + "\nswitch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=level"
                         "\nswitch.port.1.stormctrl.bcast=10")
        have = [l for l in want[TE1] if not l.startswith("storm")] + ["storm-control broadcast level 10.00"]
        self.assertEqual(drift.leftovers(want[TE1], have), [])


class DhcpSnoopingTrustTest(unittest.TestCase):
    SNOOP = lab_cfg() + "\nswitch.dhcp_snoop.status=enabled"

    def test_aggregated_uplink_is_trusted_on_the_channel_and_every_member(self):
        lag = ("\nswitch.port.11.opmode=aggregate\nswitch.port.11.lag=1"
               "\nswitch.port.12.opmode=aggregate\nswitch.port.12.lag=1")
        desired, _ = render(self.SNOOP + lag, uplink=11)
        self.assertIn("ip dhcp snooping trust", desired["Port-channel1"])
        self.assertIn("ip dhcp snooping trust", desired["TenGigabitEthernet1/0/11"])
        self.assertIn("ip dhcp snooping trust", desired["TenGigabitEthernet1/0/12"])
        self.assertIn("no ip dhcp snooping trust", desired[TE1])
        self.assertIn("ip dhcp snooping", desired["late"])

    def test_vlan_list_is_replaced_not_added_to(self):
        before, _ = render(self.SNOOP, uplink=12)
        after, _ = render(self.SNOOP.replace("switch.vlan.2.id=30\n", "").replace("switch.vlan.2.mode=tagged\n", ""),
                          uplink=12)
        cmds = cisco.commands(after, before)
        self.assertIn("no ip dhcp snooping vlan 1-4094", cmds)
        self.assertLess(cmds.index("no ip dhcp snooping vlan 1-4094"), cmds.index("ip dhcp snooping vlan 1"))

    def test_late_lines_wait_for_the_trusted_port(self):
        head, late, tail = cisco.split_late(["a", "x", "y", "b"], ["x", "y"])
        self.assertEqual((head, late, tail), (["a"], ["x", "y"], ["b"]))


class BackendSnoopingTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"CISCO_HOST": "192.0.2.10", "CISCO_USER": "u", "CISCO_PW": "p",
                                                "CISCO_PORTS": "Te1/0/1-12", "CISCO_APPLY": "1",
                                                "CISCO_UPLINK": "12", "FIRST_PUSH": "apply"})
        self.env.start()
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(logging.NOTSET)
        self.env.stop()
        self.dir.cleanup()

    def backend(self, fake):
        b = cisco.CiscoBackend(self.dir.name)

        class Conn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def create_process(self, **kw):
                return fake
        b._connect = lambda: Conn()
        return b

    def test_uplink_outside_the_port_map_is_ignored(self):
        with mock.patch.dict(os.environ, {"CISCO_UPLINK": "13"}):
            b = cisco.CiscoBackend(self.dir.name)
        self.assertIsNone(b.uplink)
        desired, _ = b._render(DhcpSnoopingTrustTest.SNOOP)
        self.assertNotIn("ip dhcp snooping", desired["late"])

    def test_refused_trust_line_holds_snooping_back(self):
        fake = FakeIOS(errors={"ip dhcp snooping trust": "% Invalid input detected at '^' marker."})
        b = self.backend(fake)
        self.assertFalse(b.apply(DhcpSnoopingTrustTest.SNOOP))
        self.assertNotIn("ip dhcp snooping", fake.typed)
        with open(b.applied_file) as fh:
            rec = json.load(fh)
        self.assertNotIn("late", rec)
        self.assertEqual(rec["TenGigabitEthernet1/0/12"], [])   # what the switch showed for it: sent again

    def test_snooping_starts_after_a_clean_trust(self):
        fake = FakeIOS()
        b = self.backend(fake)
        self.assertTrue(b.apply(DhcpSnoopingTrustTest.SNOOP))
        self.assertIn("ip dhcp snooping", fake.typed)
        self.assertLess(fake.typed.index(" ip dhcp snooping trust"), fake.typed.index("ip dhcp snooping"))

    def test_factory_adoption_refused_while_applying(self):
        b = cisco.CiscoBackend(self.dir.name)
        self.assertIn("CISCO_APPLY", b.adopt_guard("factory"))
        self.assertIsNone(b.adopt_guard("site"))
        b.apply_enabled = False
        self.assertIsNone(b.adopt_guard("factory"))


class DescriptionTest(unittest.TestCase):
    def test_question_mark_and_non_ascii_are_dropped(self):
        self.assertEqual(cisco.description("Why? cam"), "Why cam")
        self.assertEqual(cisco.description("Küche\tAP"), "KcheAP")
        self.assertIsNone(cisco.description("Port 3"))
        self.assertIsNone(cisco.description("???"))
        self.assertEqual(len(cisco.description("x" * 300)), 200)
        desired, _ = render(lab_cfg() + "\nswitch.port.1.name=Why? cam")
        self.assertIn("description Why cam", desired[TE1])


class FalseDriftTest(unittest.TestCase):
    def test_defaults_and_ranges_ios_rewrites(self):
        self.assertEqual(drift.compare(["switchport port-security maximum 1"], []), [])
        self.assertEqual(drift.compare(["ip dhcp snooping vlan 1,10,11,12"], ["ip dhcp snooping vlan 1,10-12"]), [])
        self.assertEqual(drift.compare(["ip dhcp snooping information option"], []), [])
        self.assertEqual(drift.compare(["ip dhcp snooping information option"],
                                       ["no ip dhcp snooping information option"]),
                         ["missing: ip dhcp snooping information option"])


class LongHostnameTest(unittest.TestCase):
    """IOS shows only 20 characters of the hostname in a configuration prompt (found on the live 3850-24T, whose
    UniFi name became the 24-character hostname: the push stopped at the hostname line)."""

    def test_rename_to_a_long_hostname_mid_push(self):
        from tests.test_drift import run_push
        fake = FakeIOS(chunk=4096)
        res, failed = run_push(fake, ["hostname labswitch-access-0001xyz", "interface Te1/0/1", " description a",
                                      " exit"])
        self.assertEqual(failed, set())
        self.assertIn("description a", fake.sent)

    def test_session_on_a_switch_with_a_long_hostname(self):
        from tests.test_drift import run_push
        fake = FakeIOS(host="labswitch-access-0001xyz", chunk=4096)
        res, failed = run_push(fake, ["interface Te1/0/1", " description a", " exit"])
        self.assertEqual(failed, set())
        self.assertEqual(res[1].mode, "config-if")

    def test_same_host(self):
        import cisco_session as session
        self.assertTrue(session.same_host("labswitch-access-000", "labswitch-access-0001xyz"))
        self.assertFalse(session.same_host("labswitch-acces", "labswitch-access-0001xyz"))
        self.assertFalse(session.same_host("other", "switch-a"))


class StormPpsFormTest(unittest.TestCase):
    def test_ios_short_rates_are_the_same_setting(self):
        # Read from a 3850 on 16.12: what IOS shows for what was typed.
        for typed, shown in (("2000", "2k"), ("1500", "1.5k"), ("1000000", "1m"), ("1200000", "1.2m"),
                             ("150000", "150k"), ("1250", "1250"), ("1100", "1.1k")):
            self.assertEqual(drift.compare([f"storm-control broadcast level pps {typed}"],
                                           [f"storm-control broadcast level pps {shown}"]), [], typed)
        self.assertNotEqual(drift.compare(["storm-control broadcast level pps 2000"],
                                          ["storm-control broadcast level pps 2.5k"]), [])


class AdoptGuardSshTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.loop = Loop()
        self.adopted = []
        self.server = self.loop.run(sshd.create(lambda url, key: self.adopted.append((url, key)), self.tmp.name, 0,
                                                devauth.DeviceAuth(), None,
                                                lambda login, url: "applying" if login == "factory" else None))
        self.port = ipv4_port(self.server)

    def tearDown(self):
        self.loop.stop(self.server)
        self.loop.close()
        self.tmp.cleanup()

    def test_set_adopt_with_the_factory_login_is_refused(self):
        async def adopt():
            async with asyncssh.connect("127.0.0.1", self.port, username="ubnt", password="ubnt", known_hosts=None,
                                        client_keys=None) as c:
                return await c.run("syswrapper.sh set-adopt http://ctl:8080/inform " + "b" * 32)
        r = asyncio.run(adopt())
        self.assertEqual(r.exit_status, 1)
        self.assertIn("adoption refused", r.stderr)
        self.assertEqual(self.adopted, [])


if __name__ == "__main__":
    unittest.main()
