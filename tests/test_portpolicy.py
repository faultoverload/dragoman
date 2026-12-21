import unittest

import cisco
import cisco_portpolicy as pp

PORTS = cisco.expand_ports("Gi1/0/1-4,Te1/1/3-4")
BASE = """resolv.host.1.name=lab-switch
switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.status=enabled
switch.vlan.2.id=30
switch.vlan.2.mode=exclude
switch.vlan.2.status=enabled
"""


def lines(extra, port="GigabitEthernet1/0/1"):
    desired, notes = cisco.render(cisco.parse_cfg(BASE + extra), PORTS)
    return desired[port], notes, desired


class StormTest(unittest.TestCase):
    def test_rate_is_pps_per_type(self):
        l, _, _ = lines("switch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=rate\n"
                        "switch.port.1.stormctrl.bcast=100\nswitch.port.1.stormctrl.mcast=50\nswitch.port.1.stormctrl.ucast=25\n")
        self.assertIn("storm-control broadcast level pps 100", l)
        self.assertIn("storm-control multicast level pps 50", l)
        self.assertFalse([x for x in l if "unicast" in x])   # UniFi's is unknown unicast; IOS's would be all

    def test_level_is_percent_and_only_set_types(self):
        l, notes, _ = lines("switch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=level\n"
                            "switch.port.1.stormctrl.ucast=20\nswitch.port.1.stormctrl.bcast=10\n")
        self.assertFalse([x for x in l if "unicast" in x])
        self.assertTrue(any("unknown-unicast" in n for n in notes))
        self.assertIn("storm-control broadcast level 10", l)
        self.assertFalse([x for x in l if "multicast" in x])

    def test_disabled_or_out_of_range_sends_nothing(self):
        l, _, _ = lines("switch.port.1.stormctrl.status=disabled\nswitch.port.1.stormctrl.bcast=10\n")
        self.assertFalse([x for x in l if "storm" in x])
        l, notes, _ = lines("switch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=level\nswitch.port.1.stormctrl.bcast=150\n")
        self.assertFalse([x for x in l if "storm" in x])
        self.assertTrue([n for n in notes if "out of range" in n])


class IsolationTest(unittest.TestCase):
    def test_isolation(self):
        l, _, _ = lines("switch.port.1.isolation=enabled\n")
        self.assertIn("switchport protected", l)
        l, _, _ = lines("switch.port.1.isolation=disabled\n")
        self.assertNotIn("switchport protected", l)


class PortSecurityTest(unittest.TestCase):
    CFG = ("switch.port.1.port-security=enabled\nswitch.port.1.port-security.mac.1=AA:BB:CC:00:00:01\n"
           "switch.port.1.port-security.mac.2=aa:bb:cc:00:00:02\n")

    def test_access_port_static_macs_and_maximum(self):
        l, _, _ = lines(self.CFG)
        self.assertIn("switchport port-security maximum 2", l)
        self.assertIn("switchport port-security mac-address aa:bb:cc:00:00:01", l)
        self.assertIn("switchport port-security violation restrict", l)
        # enabling comes after the maximum and the MACs
        self.assertEqual(l[-1], "switchport port-security")
        self.assertLess(l.index("switchport port-security maximum 2"), l.index("switchport port-security mac-address aa:bb:cc:00:00:01"))

    def test_trunk_port_binds_macs_to_each_vlan(self):
        l, _, _ = lines(self.CFG + "switch.vlan.2.port.1.mode=tagged\n")
        self.assertIn("switchport mode trunk", l)
        self.assertIn("switchport port-security maximum 4", l)
        self.assertIn("switchport port-security mac-address aa:bb:cc:00:00:02 vlan 30", l)
        self.assertIn("switchport port-security mac-address aa:bb:cc:00:00:02 vlan 1", l)

    def test_bad_and_empty(self):
        l, notes, _ = lines("switch.port.1.port-security=enabled\nswitch.port.1.port-security.mac.1=nonsense\n")
        self.assertFalse([x for x in l if "port-security" in x])
        self.assertEqual(len([n for n in notes if n.startswith("port 1:")]), 2)

    def test_disabled_port_is_not_called_open(self):
        # The web UI's (and the seed's) disabled combination carries port security with no MAC; the port is shut.
        l, notes, _ = lines("switch.port.1.status=disabled\nswitch.port.1.port-security=enabled\n")
        self.assertIn("shutdown", l)
        self.assertFalse([n for n in notes if "stays open" in n])
        _, notes, _ = lines("switch.port.1.port-security=enabled\n")
        self.assertTrue([n for n in notes if "stays open" in n])

    def test_removal_is_clean_and_ordered(self):
        on, _, d_on = lines(self.CFG + "switch.port.1.isolation=enabled\n")
        off, _, d_off = lines("")
        cmds = cisco.commands(d_off, d_on)
        gone = cmds[1:cmds.index(" exit")]
        gone = [c.strip() for c in gone]
        self.assertEqual(gone[:2], ["no switchport port-security mac-address aa:bb:cc:00:00:01",
                                    "no switchport port-security mac-address aa:bb:cc:00:00:02"])
        self.assertEqual(gone[-1], "no switchport port-security maximum")
        self.assertIn("no switchport port-security", gone)
        self.assertIn("no switchport protected", gone)

    def test_one_mac_removed_keeps_port_security_on(self):
        _, _, d1 = lines(self.CFG)
        _, _, d2 = lines("switch.port.1.port-security=enabled\nswitch.port.1.port-security.mac.1=aa:bb:cc:00:00:01\n")
        pre = pp.undo(d1["GigabitEthernet1/0/1"], d2["GigabitEthernet1/0/1"])
        self.assertEqual(pre, ["no switchport port-security mac-address aa:bb:cc:00:00:02"])

    def test_unchanged_sends_nothing(self):
        _, _, d = lines(self.CFG)
        self.assertEqual(cisco.commands(d, d), [])

    def test_storm_type_switch_overwrites_without_negation(self):
        _, _, a = lines("switch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=rate\nswitch.port.1.stormctrl.bcast=100\n")
        _, _, b = lines("switch.port.1.stormctrl.status=enabled\nswitch.port.1.stormctrl.type=level\nswitch.port.1.stormctrl.bcast=10\n")
        self.assertEqual(pp.undo(a["GigabitEthernet1/0/1"], b["GigabitEthernet1/0/1"]), [])
        _, _, c = lines("")
        self.assertEqual(pp.undo(a["GigabitEthernet1/0/1"], c["GigabitEthernet1/0/1"]), ["no storm-control broadcast level"])

    def test_error_detection_covers_lines_without_percent(self):
        for text in ("% Invalid input", "Configuration rejected.  Vlan not configured", "Maximum is less than number"):
            self.assertTrue(pp.ERROR_RE.match(text))
        self.assertFalse(pp.ERROR_RE.match("sw1(config-if)#switchport protected"))


class HostnameTest(unittest.TestCase):
    def test_sanitise(self):
        self.assertEqual(pp.hostname("lab-sw01"), "lab-sw01")
        self.assertEqual(pp.hostname("Core Switch_1.lab é"), "Core-Switch-1-lab")
        self.assertEqual(pp.hostname("9-floor"), "floor")
        self.assertEqual(pp.hostname("a" * 80), "a" * 63)
        self.assertEqual(pp.hostname("a" * 62 + "-b"), "a" * 62)
        self.assertIsNone(pp.hostname("123 ---"))
        self.assertIsNone(pp.hostname(None))

    def test_global_line(self):
        _, _, d = lines("")
        self.assertIn("hostname lab-switch", d["global"])


if __name__ == "__main__":
    unittest.main()
