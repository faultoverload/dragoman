"""Layer 3 (routed networks, routes, DHCP relay and server, isolation) and switch ACL rules (docs/cisco.md)."""
import re
import unittest

from tests.util import fixture
import capabilities as caps
import cisco
import cisco_acl
import cisco_drift as drift
import cisco_l3
import cisco_objects as objects

PORTS_2 = cisco.expand_ports("Te2/1/1-2")
PORTS_24 = cisco.expand_ports("Gi1/0/1-24,Te1/1/3-4")


def render(name, ports=PORTS_2, extra=""):
    return cisco.render(cisco.parse_cfg(fixture(name) + extra), ports)


def apply_ios_acl(entries, cmds):
    """What IOS 16.12 makes of an access list ({seq: entry}) under `cmds` from acl_changes(), as seen on a 3850:
    a new entry equal to one the list holds is dropped without a word, `no <seq>` deletes, resequence renumbers.
    Returns the list after each command, so a test can check what was in force in between."""
    acl, states = dict(entries), []
    for c in cmds:
        m = re.fullmatch(r"ip access-list resequence \S+ (\d+) (\d+)", c)
        if m:
            start, step = int(m.group(1)), int(m.group(2))
            acl = {start + i * step: e for i, (_, e) in enumerate(sorted(acl.items()))}
        elif re.fullmatch(r" no (\d+)", c):
            acl.pop(int(c.split()[1]), None)
        elif re.fullmatch(r" (\d+) .+", c):
            seq, e = c.strip().split(" ", 1)
            if e not in acl.values() and int(seq) not in acl:
                acl[int(seq)] = e
        states.append([e for _, e in sorted(acl.items())])
    return states


class ParseRenderTest(unittest.TestCase):
    def test_routed_network_with_dhcp_server(self):
        desired, notes = render("system_cfg_l3_dhcp_server.txt")
        self.assertEqual(desired["routing"], [
            "ip routing",
            "ip route 0.0.0.0 0.0.0.0 198.18.253.1",               # the transit's default route
            "ip route 203.0.113.128 255.255.255.128 Null0",         # black hole
            "ip route 198.51.100.0 255.255.255.0 198.18.13.10",     # next hop
            "ip route 192.0.2.0 255.255.255.0 Vlan3913",            # interface 2 = routing_interface 2's VLAN
            "ip dhcp excluded-address 198.18.13.1 198.18.13.99",
            "ip dhcp excluded-address 198.18.13.200 198.18.13.254"])
        self.assertEqual(desired["dhcp-pools"], [
            "ip dhcp pool UNIFI-3913", " network 198.18.13.0 255.255.255.0", " default-router 198.18.13.1",
            " dns-server 198.18.13.53", " lease 0 1"])
        self.assertEqual(desired["Vlan3913"], ["description l3acl-test", "ip address 198.18.13.1 255.255.255.0",
                                               "no shutdown"])
        self.assertEqual(desired["Vlan4040"][:2], ["description Inter-VLAN routing",
                                                   "ip address 198.18.253.2 255.255.255.0"])
        self.assertTrue({"vlan 3913", "vlan 4040"} <= set(desired["global"]))
        self.assertEqual((desired["acl"], desired["isolation"]), ([], []))

    def test_relay_isolation_and_acl_rules(self):
        desired, notes = render("system_cfg_l3_relay_acl_qos.txt")
        self.assertEqual(desired["Vlan3913"], [
            "description l3acl-test", "ip address 198.18.13.1 255.255.255.0", "ip helper-address 198.18.99.2",
            "ip helper-address 198.18.99.3", "ip access-group UNIFI-ISOLATE-3913 in",
            "ip access-group UNIFI-ISOLATE-3913 out", "no shutdown"])
        self.assertEqual(desired["isolation"], ["ip access-list extended UNIFI-ISOLATE-3913", " permit ip any any"])
        self.assertEqual(desired["dhcp-pools"], [])
        acl = desired["acl"]
        self.assertEqual(acl[:5], [
            "ip access-list extended UNIFI-ACL",
            " deny tcp 203.0.113.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443",   # source port_range 1-65535 = any
            " permit ip 198.18.13.0 0.0.0.255 any",                           # a network side: its gateway/24
            " deny udp any 198.51.100.0 0.0.0.127",
            " deny tcp host 192.0.2.10 eq 5353 host 198.51.100.7 eq 53"])
        self.assertEqual(len(acl), 1 + 3 + 8 + 1)   # the TCP/UDP rule: 2 sources x 2 ports x tcp, udp
        self.assertEqual(acl[-1], " permit ip any any")
        for port in PORTS_2:
            self.assertEqual(desired[port][-1], "ip access-group UNIFI-ACL in")
        self.assertTrue(any("3 MAC ACL rules not translated" in n for n in notes))
        self.assertTrue(any("QoS profiles 1, 65, 66 not translated" in n for n in notes))

    def test_routing_off_renders_nothing(self):
        desired, _ = render("system_cfg_l3_removed.txt")
        self.assertFalse(any(desired[k] for k in objects.KEYS))
        self.assertFalse([k for k in desired if k.startswith("Vlan")])
        self.assertNotIn("ip access-group UNIFI-ACL in", desired[PORTS_2[0]])

    def test_channel_gets_the_acl_too(self):
        lag = "\n".join(f"switch.port.{i}.opmode=aggregate\nswitch.port.{i}.lag=3" for i in (1, 2))
        desired, _ = render("system_cfg_l3_relay_acl_qos.txt", extra=lag)
        self.assertIn("ip access-group UNIFI-ACL in", desired["Port-channel3"])

    def test_isolation_denies_the_other_routed_networks_not_the_transit(self):
        l3 = cisco_l3.parse({
            "switch.routing_enabled": "true",
            "switch.routing_interface.1.vlan": "4040", "switch.routing_interface.1.ip": "198.18.253.2",
            "switch.routing_interface.1.mask": "255.255.255.0",
            "switch.routing_interface.2.vlan": "20", "switch.routing_interface.2.type": "vlan",
            "switch.routing_interface.2.ip": "198.18.20.1", "switch.routing_interface.2.mask": "255.255.255.0",
            "switch.routing_interface.2.purpose": "guest",
            "switch.routing_interface.3.vlan": "30", "switch.routing_interface.3.type": "vlan",
            "switch.routing_interface.3.ip": "198.18.30.1", "switch.routing_interface.3.mask": "255.255.254.0"})
        svis, blocks, vlans, notes = cisco_l3.render(l3)
        self.assertEqual(blocks["isolation"], [
            "ip access-list extended UNIFI-ISOLATE-20", " deny ip any 198.18.30.0 0.0.1.255",
            " deny ip 198.18.30.0 0.0.1.255 any", " permit ip any any"])
        self.assertIn("ip access-group UNIFI-ISOLATE-20 out", svis["Vlan20"])
        self.assertNotIn("ip access-group UNIFI-ISOLATE-30 in", svis["Vlan30"])
        self.assertEqual(vlans, {20, 30, 4040})

    def test_vlan_1_and_bad_networks_are_refused(self):
        l3 = cisco_l3.parse({"switch.routing_enabled": "true",
                             "switch.routing_interface.1.vlan": "1", "switch.routing_interface.1.ip": "192.0.2.1",
                             "switch.routing_interface.1.mask": "255.255.255.0",
                             "switch.routing_interface.2.vlan": "50", "switch.routing_interface.2.ip": "bogus",
                             "switch.routing_interface.2.mask": "255.255.255.0"})
        svis, blocks, _, notes = cisco_l3.render(l3)
        self.assertEqual(svis, {})
        self.assertEqual(blocks["routing"], ["ip routing"])
        self.assertEqual(len(notes), 2)

    def test_dhcp_pool_details(self):
        i = {"dhcp_server.ipstart": "198.18.5.1", "dhcp_server.ipend": "198.18.5.254", "dhcp_server.leasetime": "90061",
             "dns": [], "relay": [], "routes": {}}
        import ipaddress
        pool, excl, notes = cisco_l3._dhcp_pool(5, ipaddress.ip_interface("198.18.5.1/24"), i)
        self.assertEqual(excl, ["ip dhcp excluded-address 198.18.5.1"])   # the SVI's own address in the range
        self.assertEqual(pool[-1], " lease 1 1 1")

        self.assertEqual(pool[2], " default-router 198.18.5.1")
        _, _, notes = cisco_l3._dhcp_pool(5, ipaddress.ip_interface("198.18.5.1/24"),
                                          dict(i, **{"dhcp_server.ipend": "198.18.6.9"}))
        self.assertTrue(notes)

    def test_lease_as_ios_shows_it(self):
        # Seen on the 12XS: `lease 2 0` shows as `lease 2`, `lease 0 1 0` as `lease 0 1`, and one day (the
        # default) not at all; a pool going back to one day loses its line, and changes() sends `no lease`.
        self.assertEqual([cisco_l3._lease(s) for s in (172800, 3600, 86400, 88200, 30)],
                         ["lease 2", "lease 0 1", None, "lease 1 0 30", "lease 0 0 1"])
        two = ["ip dhcp pool UNIFI-5", " network 198.18.5.0 255.255.255.0", " lease 2"]
        one = two[:2]
        self.assertEqual(objects.changes(one, two)[0], ["ip dhcp pool UNIFI-5", " no lease", " exit"])

    def test_acl_entry_forms(self):
        e = cisco_acl.entry
        self.assertEqual(e({"action": "permit", "type": "ip", "src.ip": "any", "dst.ip": "any"}), "permit ip any any")
        self.assertEqual(e({"action": "deny", "type": "udp", "src.ip": "192.0.2.7/32", "src.port_range": "1-65535",
                            "dst.ip": "198.51.100.0/24", "dst.port_range": "1000-2000"}),
                         "deny udp host 192.0.2.7 198.51.100.0 0.0.0.255 range 1000 2000")
        with self.assertRaises(ValueError):
            e({"action": "deny", "type": "tcp", "src.ip": "any", "dst.ip": "any", "dst.port": "70000"})

    def test_a_bad_rule_or_too_many_translate_none(self):
        rules = {"ip": [{"action": "deny", "type": "ip", "src.ip": "any", "dst.ip": "any"},
                        {"action": "deny", "type": "tcp", "src.ip": "nonsense", "dst.ip": "any"}], "mac": []}
        block, notes = cisco_acl.render(rules)
        self.assertEqual(block, [])
        self.assertIn("NO ACL rules", notes[0])
        many = {"ip": [{"action": "deny", "type": "ip", "src.ip": f"192.0.2.{i % 250}/32", "dst.ip": "any"}
                       for i in range(cisco_acl.MAX_ENTRIES + 1)], "mac": []}
        self.assertEqual(cisco_acl.render(many)[0], [])

    def test_a_repeated_rule_is_written_once(self):
        r = {"action": "deny", "type": "ip", "src.ip": "any", "dst.ip": "192.0.2.0/24"}
        block, notes = cisco_acl.render({"ip": [r, dict(r)], "mac": []})
        self.assertEqual(block, ["ip access-list extended UNIFI-ACL", " deny ip any 192.0.2.0 0.0.0.255",
                                 " permit ip any any"])
        self.assertTrue(notes)


class CommandsTest(unittest.TestCase):
    def test_order_of_a_full_removal(self):
        on, _ = render("system_cfg_l3_relay_acl_qos.txt")
        off, _ = render("system_cfg_l3_removed.txt")
        cmds = cisco.commands(off, on)
        i = cmds.index
        self.assertLess(i(" no ip access-group UNIFI-ACL in"), i("no ip access-list extended UNIFI-ACL"))
        self.assertLess(i("no ip route 192.0.2.0 255.255.255.0 Vlan3913"), i("no interface Vlan3913"))
        self.assertLess(i("no interface Vlan3913"), i("no ip routing"))
        self.assertEqual(cmds.count("no ip routing"), 1)
        self.assertIn("no ip access-list extended UNIFI-ISOLATE-3913", cmds)
        self.assertIn("no vlan 3913", cmds)

    def test_order_of_a_first_push(self):
        off, _ = render("system_cfg_l3_removed.txt")
        on, _ = render("system_cfg_l3_relay_acl_qos.txt")
        cmds = cisco.commands(on, off)
        i = cmds.index
        self.assertLess(i("ip access-list extended UNIFI-ACL"), i("interface TenGigabitEthernet2/1/1"))
        self.assertLess(i("vlan 3913"), i("interface Vlan3913"))
        self.assertLess(i("interface Vlan3913"), i("ip route 192.0.2.0 255.255.255.0 Vlan3913"))

    def test_mode_change_server_to_relay(self):
        server, _ = render("system_cfg_l3_dhcp_server.txt")
        relay, _ = render("system_cfg_l3_relay_acl_qos.txt")
        cmds = cisco.commands(relay, server)
        self.assertIn("no ip dhcp pool UNIFI-3913", cmds)
        self.assertIn("no ip dhcp excluded-address 198.18.13.1 198.18.13.99", cmds)
        back = cisco.commands(server, relay)
        self.assertIn(" no ip helper-address 198.18.99.2", back)
        self.assertIn(" no ip access-group UNIFI-ISOLATE-3913 out", back)

    def test_acl_changes_never_lose_a_kept_entry(self):
        # The trap found on the 3850: rewriting entries by number dropped every entry that moved up (IOS silently
        # refuses an entry equal to one it holds). acl_changes() keeps the shared entries throughout.
        cases = [(["a", "b", "c", "z"], ["a", "x", "b", "c", "z"]),          # insert
                 (["a", "b", "c", "z"], ["a", "c", "z"]),                     # delete: c moves up
                 (["a", "b", "c", "z"], ["a", "B", "c", "z"]),                # change in place
                 (["a", "b", "c", "z"], ["b", "c", "a", "z"]),                # move
                 ([], ["a", "z"]), (["a", "b", "z"], ["z"])]
        for have, want in cases:
            have_l = [f"deny ip host 192.0.2.{ord(c)} any" for c in have]
            want_l = [f"deny ip host 192.0.2.{ord(c)} any" for c in want]
            cmds = objects.acl_changes("ip access-list extended T", want_l, have_l)
            states = apply_ios_acl({10 * (n + 1): e for n, e in enumerate(have_l)}, cmds)
            self.assertEqual(states[-1], want_l, (have, want))
            kept = set(have_l) & set(want_l)
            moved = {have_l[k] for k in range(len(have_l))} - {have_l[i] for i, _ in objects._lcs(have_l, want_l)}
            for s in states:
                self.assertTrue((kept - moved) <= set(s), (have, want, s))
        self.assertEqual(cmds[-1], "ip access-list resequence T 10 10")


class DriftTest(unittest.TestCase):
    def setUp(self):
        self.running = fixture("running_l3acl_12xs.txt")

    def test_running_config_matches_after_normalising(self):
        desired, _ = render("system_cfg_l3_relay_acl_qos.txt")
        found = drift.diff(desired, self.running, "1    default  active\n30   VLAN0030  active\n"
                                                  "3913 VLAN3913 active\n4040 VLAN4040 active\n")
        mine = {k: v for k, v in found.items() if k in objects.KEYS or k.startswith("Vlan")}
        self.assertEqual(mine, {})
        port = found.get("TenGigabitEthernet2/1/1", [])
        self.assertFalse([d for d in port if "access-group" in d])

    def test_hand_changes_are_found(self):
        desired, _ = render("system_cfg_l3_relay_acl_qos.txt")
        text = (self.running.replace(" ip helper-address 198.18.99.3\n", " ip helper-address 198.18.99.9\n")
                .replace(" 30 deny   udp", " 25 permit tcp any any eq 22\n 30 deny   udp")
                .replace("ip route 203.0.113.128 255.255.255.128 Null0\n", ""))
        found = drift.diff(desired, text, "1 default active\n")
        self.assertIn("missing: ip helper-address 198.18.99.3", found["Vlan3913"])
        self.assertIn("unwanted: ip helper-address 198.18.99.9", found["Vlan3913"])
        self.assertIn("ip access-list extended UNIFI-ACL: unwanted: permit tcp any any eq 22", found["acl"])
        self.assertIn("missing: ip route 203.0.113.128 255.255.255.128 Null0", found["routing"])
        base = drift.repair_base(desired, found, drift.parse_running(text)[1])
        cmds = cisco.commands(desired, base)
        self.assertIn(" no ip helper-address 198.18.99.9", cmds)
        self.assertIn("ip route 203.0.113.128 255.255.255.128 Null0", cmds)
        self.assertTrue(any(re.fullmatch(r" no \d+", c) for c in cmds))

    def test_only_what_the_agent_made_is_removed(self):
        # The running config holds a DHCP pool (from an earlier server mode) that the relay config does not want.
        relay, _ = render("system_cfg_l3_relay_acl_qos.txt")
        server, _ = render("system_cfg_l3_dhcp_server.txt")
        vlans = "1 default active\n3913 VLAN3913 active\n4040 VLAN4040 active\n"
        cmds = cisco.commands(relay, drift.live_base(relay, self.running, vlans, {}))
        self.assertNotIn("no ip dhcp pool UNIFI-3913", cmds)   # not in the record: someone else's
        cmds = cisco.commands(relay, drift.live_base(relay, self.running, vlans, server))
        self.assertIn("no ip dhcp pool UNIFI-3913", cmds)
        self.assertIn("no ip dhcp excluded-address 198.18.13.200 198.18.13.254", cmds)
        self.assertNotIn("no interface Vlan1", cmds)

    def test_routing_off_removes_what_the_record_holds(self):
        off, _ = render("system_cfg_l3_removed.txt")
        on, _ = render("system_cfg_l3_relay_acl_qos.txt")
        cmds = cisco.commands(off, drift.live_base(off, self.running, "1 default active\n", on))
        for line in ("no ip routing", "no interface Vlan3913", "no interface Vlan4040",
                     "no ip access-list extended UNIFI-ACL", "no ip route 0.0.0.0 0.0.0.0 198.18.253.1"):
            self.assertIn(line, cmds)
        self.assertNotIn("no interface Vlan1", cmds)


class ClaimsTest(unittest.TestCase):
    def test_counts_follow_their_feature(self):
        limits = {"max_l3_intf": 64, "max_static_routes": 256, "max_custom_ip_acls": 64, "max_custom_mac_acls": 64}
        sw = caps.inform_fields({"stp", "acl-ip"}, **limits)["switch_caps"]
        self.assertEqual(sw.get("max_custom_ip_acls"), 64)
        self.assertNotIn("max_custom_mac_acls", sw)
        self.assertNotIn("max_l3_intf", sw)
        self.assertEqual(sw["feature_caps"], caps.SW_STP)
        sw = caps.inform_fields({"l3-routing"}, **limits)["switch_caps"]
        self.assertEqual((sw["feature_caps"], sw["max_l3_intf"], sw["max_static_routes"]), (1, 64, 256))

    def test_unknown_limit_is_refused(self):
        with self.assertRaises(ValueError):
            caps.inform_fields({"stp"}, max_bogus=1)

    def test_catalyst_does_not_claim_mac_rules_or_qos(self):
        self.assertTrue({"l3-routing", "acl-ip"} <= cisco.CiscoBackend.features)
        self.assertFalse({"acl-mac", "qos-profile"} & cisco.CiscoBackend.features)


if __name__ == "__main__":
    unittest.main()
