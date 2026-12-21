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

    Q3 = ("switch.vlan.3.igmp_snooping=true\nswitch.vlan.3.igmp_fastleave=true\n"
          "switch.vlan.3.igmp_querier_status=true\nswitch.vlan.3.igmp_querier=192.0.2.9")

    def igmp_cmds(self, before, after):
        old, _ = render(before)
        new, _ = render(after)
        return [c for c in cisco.commands(new, old) if "igmp" in c]

    def test_snooping_off_removes_immediate_leave_and_querier(self):
        # Round-1 review: "no ip igmp snooping vlan N" alone leaves both lines in the running config (16.12).
        cmds = self.igmp_cmds(self.Q3, self.Q3.replace("igmp_snooping=true", "igmp_snooping=false"))
        self.assertEqual(cmds, ["no ip igmp snooping vlan 25 immediate-leave",
                                "no ip igmp snooping vlan 25 querier address", "no ip igmp snooping vlan 25"])

    def test_querier_off_and_fastleave_off_are_sent(self):
        after = self.Q3.replace("querier_status=true", "querier_status=false").replace("fastleave=true",
                                                                                       "fastleave=false")
        self.assertEqual(self.igmp_cmds(self.Q3, after), ["no ip igmp snooping vlan 25 immediate-leave",
                                                          "no ip igmp snooping vlan 25 querier address"])

    def test_querier_address_change_is_one_line(self):
        cmds = self.igmp_cmds(self.Q3, self.Q3.replace("192.0.2.9", "192.0.2.10"))
        self.assertEqual(cmds, ["ip igmp snooping vlan 25 querier address 192.0.2.10"])

    def test_and_back_on(self):
        off = self.Q3.replace("igmp_snooping=true", "igmp_snooping=false")
        self.assertEqual(self.igmp_cmds(off, self.Q3), ["ip igmp snooping vlan 25",
                                                        "ip igmp snooping vlan 25 immediate-leave",
                                                        "ip igmp snooping vlan 25 querier address 192.0.2.9"])

    def test_vlan_without_igmp_keys_any_more_goes_back_to_ios_defaults(self):
        # IOS keeps a VLAN's IGMP lines after "no vlan N", so they are removed from the applied record.
        cmds = self.igmp_cmds(self.Q3 + "\nswitch.vlan.2.igmp_snooping=false", "")
        self.assertCountEqual(cmds, ["no ip igmp snooping vlan 25 immediate-leave",
                                "no ip igmp snooping vlan 25 querier address", "ip igmp snooping vlan 20"])

    def test_igmp_leftovers_on_the_switch_are_drift(self):
        import cisco_drift as drift
        want, _ = render(self.Q3.replace("igmp_snooping=true", "igmp_snooping=false"))
        running = ("ip igmp snooping vlan 25 querier address 192.0.2.9      \nno ip igmp snooping vlan 25\n"
                   "ip igmp snooping vlan 25 immediate-leave\n")
        found = drift.diff({"global": want["global"]}, running, "")
        self.assertIn("unwanted: ip igmp snooping vlan 25 immediate-leave", found["global"])
        self.assertIn("unwanted: ip igmp snooping vlan 25 querier address 192.0.2.9", found["global"])

    def test_dot1x_is_only_logged(self):
        desired, notes = render(replace=[("switch.dot1x.status=disabled", "switch.dot1x.status=enabled")])
        self.assertTrue(any("802.1X" in n for n in notes))
        self.assertFalse([l for l in desired["global"] if "dot1x" in l])

    def test_second_run_sends_nothing(self):
        desired, _ = render("switch.port.19.status=disabled")
        self.assertEqual(cisco.commands(desired, desired), [])


if __name__ == "__main__":
    unittest.main()
