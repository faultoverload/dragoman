import unittest

from tests.util import fixture
import cisco

PORTS_24 = cisco.expand_ports("Gi1/0/1-24,Te1/1/3-4")
UPLINK = 25   # Te1/1/3


def render(extra="", replace=(), uplink=UPLINK):
    text = fixture("system_cfg_us24pro2_udm.txt")
    for old, new in replace:
        assert old in text, old
        text = text.replace(old, new)
    return cisco.render(cisco.parse_cfg(text + "\n" + extra), PORTS_24, uplink=uplink)


class PortDisableTest(unittest.TestCase):
    def test_status_disabled_shuts_the_port_and_others_stay_up(self):
        desired, _ = render("switch.port.19.status=disabled")
        self.assertIn("shutdown", desired["GigabitEthernet1/0/19"])
        self.assertNotIn("no shutdown", desired["GigabitEthernet1/0/19"])
        self.assertIn("no shutdown", desired["GigabitEthernet1/0/18"])

    def test_enabling_again_sends_no_shutdown_for_that_port_only(self):
        off, _ = render("switch.port.19.status=disabled")
        on, _ = render()
        cmds = cisco.commands(on, off)
        self.assertEqual(cmds[0], "interface GigabitEthernet1/0/19")
        self.assertIn(" no shutdown", cmds)
        self.assertEqual(sum(c.startswith("interface") for c in cmds), 1)


class SiteSettingsTest(unittest.TestCase):
    def test_mtu_follows_jumbo_frames(self):
        off, _ = render()
        on, _ = render(replace=[("switch.jumboframes=disabled", "switch.jumboframes=enabled")])
        self.assertIn("system mtu 1500", off["global"])
        self.assertIn("system mtu 9198", on["global"])

    def test_dhcp_snooping_trusts_only_the_uplink_and_starts_last(self):
        desired, _ = render()
        self.assertIn("ip dhcp snooping trust", desired["TenGigabitEthernet1/1/3"])
        self.assertIn("no ip dhcp snooping trust", desired["GigabitEthernet1/0/1"])
        self.assertEqual(desired["late"][-1], "ip dhcp snooping")
        self.assertIn("ip dhcp snooping vlan 1,20,25,30,40,50,70,80", desired["late"])
        cmds = cisco.commands(desired, {})
        self.assertLess(cmds.index(" ip dhcp snooping trust"), cmds.index("ip dhcp snooping"))

    def test_dhcp_snooping_off_removes_it(self):
        desired, _ = render(replace=[("switch.dhcp_snoop.status=enabled", "switch.dhcp_snoop.status=disabled")])
        self.assertIn("no ip dhcp snooping", desired["late"])
        self.assertNotIn("ip dhcp snooping", desired["late"])

    def test_dhcp_snooping_needs_a_known_uplink(self):
        # No uplink, or one outside the port map: snooping is kept off (its off form), never on with no trust.
        for uplink in (None, 99):
            desired, notes = render(uplink=uplink)
            self.assertIn("no ip dhcp snooping", desired["late"])
            self.assertNotIn("ip dhcp snooping", desired["late"])
            self.assertNotIn("ip dhcp snooping trust", [l for b in desired.values() for l in b])
            self.assertTrue(any("CISCO_UPLINK" in n for n in notes))

    def test_dhcp_guard_servers_are_logged_not_guessed(self):
        desired, notes = render("switch.dhcp_guard.1.server=192.0.2.2\nswitch.dhcp_guard.1.vlan=1\n"
                                "switch.dhcp_guard.1.status=enabled")
        self.assertTrue(any("192.0.2.2" in n for n in notes))
        self.assertFalse([l for l in desired["global"] if "guard" in l])

    def test_igmp_snooping_per_vlan(self):
        desired, _ = render("switch.vlan.2.igmp_snooping=false\nswitch.vlan.3.igmp_snooping=true\n"
                            "switch.vlan.3.igmp_fastleave=true\nswitch.vlan.3.igmp_querier_status=true\n"
                            "switch.vlan.3.igmp_querier=192.0.2.9")
        g = desired["global"]
        self.assertIn("ip igmp snooping vlan 1", g)                      # fixture's VLAN 1 is true
        self.assertIn("no ip igmp snooping vlan 20", g)
        self.assertIn("ip igmp snooping vlan 25 immediate-leave", g)
        self.assertIn("ip igmp snooping vlan 25 querier address 192.0.2.9", g)

    def test_dot1x_is_only_logged(self):
        desired, notes = render(replace=[("switch.dot1x.status=disabled", "switch.dot1x.status=enabled")])
        self.assertTrue(any("802.1X" in n for n in notes))
        self.assertFalse([l for l in desired["global"] if "dot1x" in l])

    def test_second_run_sends_nothing(self):
        desired, _ = render("switch.port.19.status=disabled")
        self.assertEqual(cisco.commands(desired, desired), [])


if __name__ == "__main__":
    unittest.main()
