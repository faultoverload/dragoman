"""Voice VLAN, LLDP-MED, egress rate limit and loop protection on the Catalyst backend (agent/cisco_edgeport.py,
docs/cisco.md "Edge ports"), offline. The IOS forms were proven on a 3850-12XS (16.12.07)."""

import unittest

from tests.util import fixture
import capabilities as caps
import cisco
import cisco_drift as drift
import cisco_edgeport as edge
import cisco_seed
import seed

PORTS = cisco.expand_ports("Gi1/0/1-8")
LAB = fixture("system_cfg_edgeport_lab.txt")
BASE = """switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.status=enabled
switch.vlan.2.id=30
switch.vlan.2.mode=tagged
switch.vlan.2.status=enabled
switch.vlan.3.id=40
switch.vlan.3.mode=exclude
switch.vlan.3.status=enabled
"""


def render(text, ports=PORTS):
    return cisco.render(cisco.parse_cfg(text), ports)


class VoiceTest(unittest.TestCase):
    def test_only_the_voice_vlan_tagged_is_an_access_port_with_a_voice_vlan(self):
        desired, notes = render(LAB)
        l = desired["GigabitEthernet1/0/5"]
        self.assertEqual(l[1:7], ["switchport mode access", "switchport nonegotiate", "switchport access vlan 1",
                                  "no switchport trunk native vlan", "no switchport trunk allowed vlan",
                                  "switchport voice vlan 30"])
        # IOS adds portfast with a voice VLAN; the STP lines after it state UniFi's edge setting (auto: an access
        # port is an edge).
        self.assertLess(l.index("switchport voice vlan 30"), l.index("spanning-tree portfast"))
        self.assertFalse([n for n in notes if "voice" in n])

    def test_voice_with_more_tagged_stays_a_trunk_and_is_noted(self):
        desired, notes = render(BASE + "switch.vlan.3.port.1.mode=tagged\nswitch.vlan.2.port.1.voice=enabled\n")
        l = desired["GigabitEthernet1/0/1"]
        self.assertIn("switchport mode trunk", l)
        self.assertIn("switchport trunk allowed vlan 1,30,40", l)
        self.assertIn("no switchport voice vlan", l)
        self.assertTrue([n for n in notes if "port 1: voice VLAN 30" in n and "other VLANs" in n])

    def test_voice_with_a_mac_filter_or_in_an_aggregation_stays_a_trunk(self):
        desired, notes = render(BASE + "switch.vlan.2.port.1.voice=enabled\nswitch.port.1.port-security=enabled\n"
                                "switch.port.1.port-security.mac.1=02:00:00:00:00:01\n")
        self.assertIn("switchport mode trunk", desired["GigabitEthernet1/0/1"])
        self.assertTrue([n for n in notes if "MAC filter" in n])
        desired, notes = render(BASE + "switch.vlan.2.port.2.voice=enabled\n"
                                "switch.port.2.opmode=aggregate\nswitch.port.2.lag=1\n"
                                "switch.port.3.opmode=aggregate\nswitch.port.3.lag=1\n")
        self.assertIn("switchport mode trunk", desired["GigabitEthernet1/0/2"])
        self.assertTrue([n for n in notes if "aggregation" in n])

    def test_every_port_without_one_clears_it(self):
        desired, _ = render(BASE)
        self.assertIn("no switchport voice vlan", desired["GigabitEthernet1/0/4"])

    def test_disabled_voice_key_or_vlan_is_ignored(self):
        desired, _ = render(BASE + "switch.vlan.2.port.1.voice=disabled\nswitch.vlan.9.port.2.voice=enabled\n")
        self.assertIn("switchport mode trunk", desired["GigabitEthernet1/0/1"])
        self.assertIn("switchport mode trunk", desired["GigabitEthernet1/0/2"])


class LldpMedTest(unittest.TestCase):
    def test_on_and_off(self):
        desired, notes = render(LAB)
        self.assertEqual([l for l in desired["GigabitEthernet1/0/5"] if "med-tlv" in l],
                         ["lldp med-tlv-select network-policy", "lldp med-tlv-select location",
                          "lldp med-tlv-select inventory-management"])
        self.assertEqual([l for l in desired["GigabitEthernet1/0/6"] if "med-tlv" in l],
                         ["no lldp med-tlv-select network-policy", "no lldp med-tlv-select location",
                          "no lldp med-tlv-select inventory-management"])
        self.assertTrue([n for n in notes if n.startswith("port 7: LLDP-MED topology change")])

    def test_no_key_leaves_the_switch_alone(self):
        desired, _ = render(BASE)
        self.assertFalse([l for l in desired["GigabitEthernet1/0/1"] if "med-tlv" in l or "keepalive" in l])

    def test_drift_reads_the_no_forms(self):
        on = ["lldp med-tlv-select location"]
        off = ["no lldp med-tlv-select location"]
        self.assertEqual(drift.compare(on, []), [])                     # IOS shows nothing while it is on
        self.assertEqual(drift.compare(on, off), ["missing: lldp med-tlv-select location"])
        self.assertEqual(drift.compare(off, off), [])
        self.assertEqual(drift.compare(off, []), ["missing: no lldp med-tlv-select location"])


class EgressTest(unittest.TestCase):
    def test_port_policy_and_block(self):
        desired, _ = render(LAB)
        self.assertEqual(desired["GigabitEthernet1/0/7"][-1], "service-policy output unifi-egress-port7")
        self.assertNotIn("service-policy output unifi-egress-port6", desired["GigabitEthernet1/0/6"])
        block = desired["@egress"]
        i = block.index("policy-map unifi-egress-port7")
        self.assertEqual(block[i:i + 5], ["policy-map unifi-egress-port7", " class class-default",
                                          "  shape average 2500000000", "  exit", " exit"])
        self.assertIn("  shape average 5000000", block)
        self.assertEqual([l for l in block if l.startswith("no ")],
                         [f"no policy-map unifi-egress-port{n}" for n in (1, 2, 3, 4, 5, 6)])

    def test_out_of_range_is_not_limited(self):
        desired, notes = render(BASE + "switch.port.1.egress_rate_limit_kbps=10\n")
        self.assertIn("no policy-map unifi-egress-port1", desired["@egress"])
        self.assertTrue([n for n in notes if "out of range" in n])

    def test_a_limit_that_goes_is_detached_before_its_policy_is_removed(self):
        before, _ = render(BASE + "switch.port.2.egress_rate_limit_kbps=64\n")
        after, _ = render(BASE)
        cmds = cisco.commands(after, before)
        # IOS refuses `no service-policy output` once the map is gone ("% policy map ... not configured").
        self.assertLess(cmds.index(" no service-policy output unifi-egress-port2"),
                        cmds.index("no policy-map unifi-egress-port2"))
        self.assertFalse([c for c in cmds if c.strip().startswith("service-policy")])

    def test_a_new_rate_changes_the_policy_in_place(self):
        before, _ = render(BASE + "switch.port.2.egress_rate_limit_kbps=64\n")
        after, _ = render(BASE + "switch.port.2.egress_rate_limit_kbps=2000\n")
        cmds = cisco.commands(after, before)
        self.assertIn("  shape average 2000000", cmds)
        self.assertFalse([c for c in cmds if "service-policy" in c])   # same name: the port keeps it

    def test_drift_finds_a_policy_of_ours_the_controller_does_not_want(self):
        desired, _ = render(BASE)
        running = "policy-map unifi-egress-port3\n class class-default\n  shape average 1000000\n"
        found = drift.diff({"@egress": desired["@egress"]}, running, "1 default active\n")
        self.assertEqual(found, {"@egress": ["unwanted: policy-map unifi-egress-port3"]})

    def test_the_attach_refusal_is_an_error(self):
        self.assertTrue(cisco.ios_error(" Policy map unifi-egress-port7 is already attached"))
        self.assertFalse(cisco.ios_error("policy-map unifi-egress-port7"))

    def test_undo_leaves_other_service_policies_alone(self):
        import cisco_portpolicy as pp
        self.assertEqual(pp.undo(["service-policy output unifi-egress-port3", "service-policy output OPERATOR"], []),
                         ["no service-policy output unifi-egress-port3"])


class KeepaliveTest(unittest.TestCase):
    SHOW = """GigabitEthernet1/0/1 is up, line protocol is up (connected)
  Keepalive set (10 sec)
GigabitEthernet1/0/2 is down, line protocol is down (notconnect)
  Keepalive set (10 sec)
GigabitEthernet1/1/1 is down, line protocol is down (notconnect)
  Keepalive not set
TenGigabitEthernet1/1/3 is up, line protocol is up (connected)
  Keepalive not set
Vlan1 is up, line protocol is up , Autostate Enabled
  Keepalive not supported
"""

    def test_parse(self):
        self.assertEqual(edge.parse_keepalive(self.SHOW), {
            "GigabitEthernet1/0/1": 10, "GigabitEthernet1/0/2": 10, "GigabitEthernet1/1/1": None,
            "TenGigabitEthernet1/1/3": None, "Vlan1": None})

    def test_annotate_writes_the_default_keepalive_of_built_in_copper_ports(self):
        running = ("interface GigabitEthernet1/0/1\n description a\n!\ninterface GigabitEthernet1/0/2\n no keepalive\n"
                   "!\ninterface GigabitEthernet1/1/1\n!\ninterface TenGigabitEthernet1/1/3\n keepalive 10\n!\nend\n")
        sections = drift.parse_running(edge.annotate_running(running, self.SHOW))[1]
        self.assertEqual(sections["interface GigabitEthernet1/0/1"], ["description a", "keepalive 10"])
        self.assertEqual(sections["interface GigabitEthernet1/0/2"], ["no keepalive"])
        self.assertEqual(sections["interface GigabitEthernet1/1/1"], [])
        self.assertEqual(sections["interface TenGigabitEthernet1/1/3"], ["keepalive 10"])
        self.assertEqual(edge.annotate_running(running, "% Invalid input"), running)

    def test_lines_and_recovery(self):
        desired, _ = render(LAB)
        self.assertIn("keepalive 10", desired["GigabitEthernet1/0/8"])
        self.assertIn("no keepalive", desired["GigabitEthernet1/0/7"])
        self.assertIn("errdisable recovery cause loopback", desired["global"])
        desired, _ = render(LAB.replace("switch.port.8.keepalive=enabled", "switch.port.8.keepalive=disabled"))
        self.assertIn("no errdisable recovery cause loopback", desired["global"])
        desired, _ = render(BASE)
        self.assertFalse([l for l in desired["global"] if "loopback" in l])

    def test_drift_against_an_annotated_config(self):
        self.assertEqual(drift.compare(["no keepalive"], ["keepalive 10"]),
                         ["keepalive: switch has 10, wanted the IOS default"])
        self.assertEqual(drift.compare(["no keepalive"], ["no keepalive"]), [])
        self.assertEqual(drift.compare(["no keepalive"], []), [])
        self.assertEqual(drift.compare(["keepalive 10"], []), ["keepalive: switch has the IOS default, wanted 10"])

    def test_loop_recovery_is_harmless_for_the_held_first_push(self):
        d = drift.Diff("missing: errdisable recovery cause loopback", "missing",
                       line="errdisable recovery cause loopback")
        self.assertTrue(cisco_seed.harmless(d, {1}))
        d = drift.Diff("missing: no keepalive", "value", key="keepalive", have="10", want=None)
        self.assertFalse(cisco_seed.harmless(d, {1}))   # seeded instead: the switch's setting goes to the controller


class SeedTest(unittest.TestCase):
    NETS = {1: "net1", 30: "net30"}

    def test_switch_state(self):
        rates = edge.policies({"policy-map unifi-egress-port3": ["class class-default", "shape average 5000000"],
                               "policy-map OPERATOR": ["class class-default", "shape average 7000"]})
        self.assertEqual(rates, {"unifi-egress-port3": 5000})
        st, _ = cisco_seed.port_state(["switchport mode access", "switchport voice vlan 30", "keepalive 10",
                                       "no lldp med-tlv-select location",
                                       "service-policy output unifi-egress-port3"], rates)
        self.assertEqual((st["native"], st["tagged"], st["voice"]), (1, frozenset({30}), 30))
        self.assertEqual((st["keepalive"], st["lldpmed"], st["egress_kbps"]), (True, False, 5000))
        fields, why = seed.override(st, self.NETS)
        self.assertIsNone(why)
        self.assertEqual({k: fields[k] for k in ("port_keepalive_enabled", "lldpmed_enabled",
                                                 "egress_rate_limit_kbps_enabled", "egress_rate_limit_kbps",
                                                 "voice_networkconf_id")},
                         {"port_keepalive_enabled": True, "lldpmed_enabled": False,
                          "egress_rate_limit_kbps_enabled": True, "egress_rate_limit_kbps": 5000,
                          "voice_networkconf_id": "net30"})
        self.assertEqual(fields["native_networkconf_id"], "net1")   # VLAN 30 tagged: the voice VLAN is one

    def test_defaults_and_an_unknown_voice_network(self):
        st, notes = cisco_seed.port_state(["switchport mode trunk", "switchport voice vlan 30"])
        self.assertEqual((st["voice"], st["keepalive"], st["lldpmed"], st["egress_kbps"]), (0, False, True, 0))
        self.assertTrue([n for n in notes if "voice VLAN 30 on a trunk" in n])
        fields, _ = seed.override(st, self.NETS)
        self.assertEqual((fields["voice_networkconf_id"], fields["egress_rate_limit_kbps_enabled"]), ("", False))
        self.assertNotIn("egress_rate_limit_kbps", fields)
        st, _ = cisco_seed.port_state(["switchport mode access", "switchport voice vlan 99"])
        fields, why = seed.override(st, self.NETS)
        self.assertIsNone(fields)
        self.assertIn("99", why)

    def test_a_backend_that_reads_none_of_it_writes_none_of_it(self):
        fields, _ = seed.override(seed.port_state(), self.NETS)
        self.assertFalse({"port_keepalive_enabled", "lldpmed_enabled", "egress_rate_limit_kbps_enabled",
                          "voice_networkconf_id"} & set(fields))


class ClaimsTest(unittest.TestCase):
    def test_bits(self):
        b = caps.bits({"lldp-med", "egress-rate-limit", "loop-protection"})["feature_caps"]
        self.assertEqual(b, caps.SW_LLDP_MED | caps.SW_EGRESS_RATE_LIMIT | caps.SW_KEEPALIVE_LOOP_PROTECTION)
        self.assertLessEqual({"lldp-med", "egress-rate-limit", "loop-protection"}, set(cisco.CiscoBackend.features))
