"""How the agent reaches the Catalyst (agent/cisco_mgmt.py, docs/cisco.md "Management"): routing only out of band, an
SVI or `ip routing` the agent did not make never rewritten or removed, UNIFI-ACL never locking the agent out."""
import logging
import os
import tempfile
import unittest
from unittest import mock

from tests.util import fixture
import cisco
import cisco_drift as drift
import cisco_mgmt

PORTS = cisco.expand_ports("Te2/1/1-2")
VLANS = "1 default active\n10 MGMT active\n3913 VLAN3913 active\n4040 VLAN4040 active\n"
OOB = """interface GigabitEthernet0/0
 vrf forwarding Mgmt-vrf
 ip address 192.0.2.12 255.255.255.0
interface Vlan1
 ip address 198.51.100.12 255.255.255.0
"""
# Managed through an SVI, with `ip default-gateway` as its way back to an agent on another subnet.
INBAND = """interface GigabitEthernet0/0
 vrf forwarding Mgmt-vrf
 no ip address
 shutdown
interface Vlan1
 no ip address
interface Vlan3913
 ip address 198.18.13.5 255.255.255.0
ip default-gateway 198.18.13.1
"""
SERVER = "system_cfg_l3_dhcp_server.txt"     # VLAN 3913 routed with a DHCP server, the transit on 4040
RELAY_ACL = "system_cfg_l3_relay_acl_qos.txt"  # the same with relay, isolation and ACL rules
REMOVED = "system_cfg_l3_removed.txt"         # routing off again


def render(name, **kw):
    return cisco.render(cisco.parse_cfg(fixture(name)), PORTS, **kw)


class FindTest(unittest.TestCase):
    def test_out_of_band(self):
        m = cisco_mgmt.find(OOB, "192.0.2.12")
        self.assertEqual((m.kind, m.interface, m.vrf, m.keep_open), ("oob", "GigabitEthernet0/0", "Mgmt-vrf", ()))
        self.assertTrue(m.routing_ok)

    def test_in_band(self):
        m = cisco_mgmt.find(INBAND, "198.18.13.5")
        self.assertEqual((m.kind, m.interface, m.keep_open), ("inband", "Vlan3913", ("198.18.13.5",)))
        self.assertFalse(m.routing_ok)

    def test_unknown_keeps_every_global_address_open(self):
        m = cisco_mgmt.find(OOB, "203.0.113.9")   # e.g. reached through NAT
        self.assertEqual((m.kind, m.keep_open), ("unknown", ("198.51.100.12",)))
        self.assertFalse(m.routing_ok)
        self.assertEqual(cisco_mgmt.find(OOB, "switch.invalid", resolved=()).kind, "unknown")

    def test_hand_made(self):
        running = fixture("running_l3acl_12xs.txt")
        self.assertEqual(cisco_mgmt.hand_made(running, {}), (frozenset({1, 3913, 4040}), True))
        on, _ = render(RELAY_ACL)
        self.assertEqual(cisco_mgmt.hand_made(running, on), (frozenset({1}), False))


class HandMadeTest(unittest.TestCase):
    def test_an_existing_svi_is_not_taken_over_nor_deleted_later(self):
        # The reviewed failure: UniFi routes VLAN 3913, whose SVI the operator made (a management address).
        desired, notes = render(SERVER, hand_svis=frozenset({3913}))
        self.assertNotIn("Vlan3913", desired)
        self.assertFalse([l for l in desired["dhcp-pools"] if "3913" in l])
        self.assertIn("Vlan4040", desired)
        self.assertTrue(any("already has interface Vlan3913" in n for n in notes))
        # Never in the record, so routing off later leaves it.
        off, _ = render(REMOVED)
        running = INBAND.replace("interface GigabitEthernet0/0", "interface Vlan4040\n ip address 198.18.253.2 "
                                 "255.255.255.0\nip routing\ninterface GigabitEthernet0/0")
        cmds = cisco.commands(off, drift.live_base(off, running, VLANS, desired))
        self.assertIn("no interface Vlan4040", cmds)
        self.assertNotIn("no interface Vlan3913", cmds)
        self.assertNotIn("no vlan 3913", cmds)

    def test_hand_set_ip_routing_is_never_removed(self):
        desired, _ = render(SERVER, hand_routing=True)
        self.assertNotIn("ip routing", desired["routing"])
        self.assertIn("ip route 0.0.0.0 0.0.0.0 198.18.253.1", desired["routing"])
        off, _ = render(REMOVED)
        running = fixture("running_l3acl_12xs.txt")
        cmds = cisco.commands(off, drift.live_base(off, running, VLANS, desired))
        self.assertNotIn("no ip routing", cmds)
        self.assertIn("no interface Vlan3913", cmds)


class AclTest(unittest.TestCase):
    def test_in_band_the_list_starts_with_the_agents_own_access(self):
        desired, _ = render(RELAY_ACL, keep_open=("198.18.13.5",))
        self.assertEqual(desired["acl"][:3], ["ip access-list extended UNIFI-ACL",
                                              " permit tcp any host 198.18.13.5 eq 22",
                                              " permit tcp any host 198.18.13.5 eq 443"])
        plain, _ = render(RELAY_ACL)
        self.assertEqual(desired["acl"][3:], plain["acl"][1:])

    def test_no_rules_no_list(self):
        desired, _ = render(REMOVED, keep_open=("198.18.13.5",))
        self.assertEqual(desired["acl"], [])


class BackendTest(unittest.TestCase):
    def backend(self, host, running):
        env = {"CISCO_HOST": host, "CISCO_USER": "u", "CISCO_PW": "p", "CISCO_PORTS": "Te2/1/1-2",
               "CISCO_UPLINK": "2", "CISCO_APPLY": "0"}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with mock.patch.dict(os.environ, env):
            b = cisco.CiscoBackend(self.tmp.name)
        b.first.release()

        async def show(cmds):   # the running config, VLAN and keepalive reads; nothing else is asked here
            return [running, VLANS, ""] if cmds[0] == "show running-config" else [""] * len(cmds)
        b._show = show
        return b

    def dry_run(self, b, name):
        with self.assertLogs("fakeswitch.cisco", logging.INFO) as logs:
            b.apply(fixture(name))
        return "\n".join(logs.output)

    def test_in_band_switch_is_not_routed(self):
        # The reviewed failure: `ip routing` would make IOS ignore `ip default-gateway`, the agent's way in.
        b = self.backend("198.18.13.5", INBAND)
        self.assertIn("l3-routing", b.features)
        text = self.dry_run(b, RELAY_ACL)
        self.assertNotIn("l3-routing", b.features)   # no longer offered by the controller
        self.assertIn("managed in band (Vlan3913", text)
        self.assertIn("layer 3 routing no longer claimed", text)
        for line in ("ip routing", "interface Vlan", "ip route 0.0.0.0"):
            self.assertNotIn(f"  {line}", text)
        self.assertIn("permit tcp any host 198.18.13.5 eq 22", text)

    def test_out_of_band_switch_routes(self):
        b = self.backend("192.0.2.12", OOB)
        text = self.dry_run(b, SERVER)
        self.assertIn("l3-routing", b.features)
        self.assertIn("managed out of band (GigabitEthernet0/0, vrf Mgmt-vrf)", text)
        self.assertIn("  ip routing", text)
        self.assertIn("  interface Vlan3913", text)


if __name__ == "__main__":
    unittest.main()
