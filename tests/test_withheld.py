"""Features an operator withholds (DEVICE_FEATURES_OFF, docs/cisco.md "Withheld features"): not claimed, and the
Catalyst's translator for them skipped, so the switch's own setting is left alone, whatever keys arrive."""

import os
import re
import tempfile
import unittest
from unittest import mock

from tests.util import fixture
import capabilities as caps
import cisco
import cisco_drift as drift
import cisco_l3
import cisco_objects
import dragoman
import settings
from tests import test_dot1x

ENV = {"CISCO_HOST": "192.0.2.1", "CISCO_USER": "u", "CISCO_PW": "p", "CISCO_PORTS": "Gi1/0/1-8", "CISCO_UPLINK": "8"}
PORTS = cisco.expand_ports("Gi1/0/1-8")
EDGE = fixture("system_cfg_edgeport_lab.txt")
ALL = cisco.CiscoBackend.features


def render(text, off=()):
    return cisco.render(cisco.parse_cfg(text), PORTS, features=ALL - set(off))


def lines(desired):
    return [l for k, v in desired.items() if cisco.drift.is_interface(k) for l in v]


class ClaimsTest(unittest.TestCase):
    def backend(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, ENV):
            return cisco.CiscoBackend(d)

    def test_withheld_features_are_not_claimed(self):
        b = self.backend()
        b.withhold(["loop-protection", "dot1x", "l3-routing", "acl-ip"])
        f = dragoman.caps_fields(b)["switch_caps"]
        self.assertFalse(f["feature_caps"] & (caps.SW_KEEPALIVE_LOOP_PROTECTION | caps.SW_DOT1X | caps.SW_L3_ROUTING))
        self.assertTrue(f["feature_caps"] & caps.SW_LLDP_MED)
        for key in ("max_l3_intf", "max_static_routes", "max_custom_ip_acls"):
            self.assertNotIn(key, f)   # a count goes with its feature

    def test_only_optional_features_can_be_withheld(self):
        b = self.backend()
        with self.assertRaises(ValueError):
            b.withhold(["stp"])     # leaving it alone is not what the translator does without its keys
        with self.assertRaises(ValueError):
            b.withhold(["acl-mac"])  # not claimed in the first place
        self.assertEqual(b.features, ALL)

    def test_the_simulated_switch_can_withhold_anything_it_claims(self):
        p = dragoman.Ports()
        p.withhold(["stp", "lacp"])
        self.assertNotIn("stp", p.features)

    def test_settings_check_names_what_the_catalyst_cannot_withhold(self):
        env = dict(ENV, DEVICE_BACKEND="cisco", DEVICE_MAC="74:83:c2:00:00:01", DEVICE_FEATURES_OFF="dot1x,stp")
        errs = settings.validate(env)[0]
        self.assertEqual(len(errs), 1)
        self.assertIn("cannot withhold stp", errs[0])
        self.assertEqual(settings.validate(dict(env, DEVICE_FEATURES_OFF="dot1x,acl-ip"))[0], [])
        self.assertIn("unknown features", settings.validate(dict(env, DEVICE_FEATURES_OFF="nope"))[0][0])


class RenderTest(unittest.TestCase):
    def test_edge_port_lines_are_left_alone(self):
        desired, _ = render(EDGE, ["lldp-med", "loop-protection", "egress-rate-limit"])
        port = lines(desired)
        for word in ("keepalive", "lldp med-tlv-select", "service-policy", "voice vlan"):
            self.assertFalse([l for l in port if word in l], word)
        self.assertNotIn("@egress", desired)
        self.assertNotIn("errdisable recovery cause loopback", desired["global"])
        # The voice port stays the trunk its VLANs make it (the voice line arrives even without the MED claim).
        self.assertIn("switchport mode trunk", desired["GigabitEthernet1/0/5"])

    def test_each_edge_feature_alone(self):
        desired, _ = render(EDGE, ["loop-protection"])
        self.assertFalse([l for l in lines(desired) if "keepalive" in l])
        self.assertTrue([l for l in lines(desired) if "med-tlv-select" in l])
        self.assertIn("@egress", desired)

    def test_dot1x_lines_and_block_are_left_out(self):
        text = test_dot1x.cfg_text()
        desired, _ = cisco.render(cisco.parse_cfg(text), test_dot1x.PORTS, features=ALL - {"dot1x"})
        self.assertNotIn("@dot1x", desired)
        self.assertFalse([l for l in lines(desired) if l.startswith(("authentication", "dot1x", "mab"))])

    def test_hand_made_dot1x_is_not_drift_while_withheld(self):
        desired, _ = cisco.render(cisco.parse_cfg(test_dot1x.cfg_text(test_dot1x.OFF)), test_dot1x.PORTS,
                                  features=ALL - {"dot1x"})
        name = "TenGigabitEthernet2/0/7"
        running = f"interface {name}\n authentication port-control auto\n dot1x pae authenticator\n"
        found = drift.diff({name: desired[name]}, running, "")
        self.assertFalse([d for d in found.get(name, []) if "authentication" in d or "dot1x" in d])

    def test_layer3_and_acl_objects_are_left_out_and_never_removed(self):
        text = fixture("system_cfg_l3_relay_acl_qos.txt")
        full, _ = render(text)
        desired, _ = render(text, ["l3-routing", "acl-ip"])
        for key in ("routing", "dhcp-pools", "isolation", "acl"):
            self.assertIn(key, full)
            self.assertNotIn(key, desired)
        self.assertFalse([k for k in desired if k.startswith("Vlan")])
        self.assertFalse([l for l in lines(desired) if "access-group" in l])
        # A record from when they were claimed: withholding them later removes nothing.
        record = dict(desired, **{k: full[k] for k in ("routing", "acl")},
                      **{k: v for k, v in full.items() if k.startswith("Vlan")})
        self.assertEqual([c for c in cisco.commands(desired, record) if c.startswith("no ")], [])


def running_from(desired):
    """A running config as IOS would show it after `desired` was pushed (the "on" lines; enough for removals)."""
    out = []
    for key, lines in desired.items():
        if drift.is_interface(key):
            out += [f"interface {key}"] + [f" {l}" for l in lines if not l.startswith("no ")]
        elif key in ("global", "late", "monitor", "mrouter", "blocked") or key.startswith("@") \
                or key in cisco_objects.KEYS:
            out += [l for l in lines if not l.strip().startswith(("no ", "exit"))]
    return "\n".join(out) + "\n"


def vlan_brief(desired):
    vids = {1} | {int(l.split()[1]) for l in desired["global"] if re.fullmatch(r"vlan \d+", l)}
    return "".join(f"{v} VLAN{v:04d} active\n" for v in sorted(vids))


class WithheldAfterUseTest(unittest.TestCase):
    """The reviewed failure: withholding a feature that was in use removed what it had made (the routed VLANs, the
    ACL's access groups, the egress policies' attachments), leaving SVIs on deleted VLANs and orphaned objects."""

    def assert_left_alone(self, text, off, pattern):
        """Nothing matching `pattern` is sent once `off` is withheld, with the record of a push that had it."""
        full, _ = render(text)
        desired, _ = render(text, off)
        for base in (full, drift.live_base(desired, running_from(full), vlan_brief(full), full)):
            cmds = cisco.commands(desired, base)
            self.assertEqual([c.strip() for c in cmds if re.match(pattern, c.strip())], [], off)

    def test_layer3(self):
        # The routed VLANs as networks the switch does not otherwise carry: only routing put them there.
        text = "".join(l for l in fixture("system_cfg_l3_relay_acl_qos.txt").splitlines(True)
                       if not re.match(r"switch\.vlan\.[34]\.", l))
        self.assert_left_alone(text, ["l3-routing"],
                               r"no (vlan \d+|interface Vlan|ip rout|ip helper|ip dhcp (pool|excluded)|"
                               r"ip access-list extended UNIFI-ISOLATE)")

    def test_acl(self):
        self.assert_left_alone(fixture("system_cfg_l3_relay_acl_qos.txt"), ["acl-ip"], r"no ip access-")

    def test_egress(self):
        self.assert_left_alone(EDGE, ["egress-rate-limit"], r"no (service-policy|policy-map)")

    def test_igmp(self):
        self.assert_left_alone(fixture("system_cfg_multicast_lab.txt"), ["igmp-snooping"], r".*igmp")

    def test_the_record_keeps_a_withheld_features_blocks(self):
        # So the agent still knows what it made when the feature is claimed again.
        full, _ = render(fixture("system_cfg_l3_relay_acl_qos.txt"))
        desired, _ = render(fixture("system_cfg_l3_relay_acl_qos.txt"), ["l3-routing", "acl-ip"])
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, ENV):
            b = cisco.CiscoBackend(d)
            b._write_record(full)
            b.withhold(["l3-routing", "acl-ip"])
            b._write_record(desired)
            rec = b._applied()
        for key in ("routing", "dhcp-pools", "isolation", "acl", "Vlan3913", "Vlan4040"):
            self.assertEqual(rec[key], full[key], key)
        self.assertIn("vlan 4040", rec["global"])


class IgmpWithheldTest(unittest.TestCase):
    def test_no_igmp_line_and_no_router_ports(self):
        desired, _ = render(fixture("system_cfg_multicast_lab.txt"), ["igmp-snooping"])
        self.assertFalse([l for l in desired["global"] if "igmp" in l])
        self.assertNotIn("mrouter", desired)
        # A switch's own IGMP lines are not drift while it is withheld.
        running = "ip igmp snooping vlan 30 immediate-leave\nno ip igmp snooping vlan 1\n"
        self.assertFalse([d for d in drift.diff(desired, running, "1 default active\n30 v active\n")
                          .get("global", []) if "igmp" in d])

    def test_withholding_it_takes_the_advanced_keys_too(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, ENV):
            b = cisco.CiscoBackend(d)
        b.withhold(["igmp-snooping"])
        self.assertFalse({"igmp-snooping", "igmp-snooping-advanced"} & b.features)
        env = dict(ENV, DEVICE_BACKEND="cisco", DEVICE_MAC="74:83:c2:00:00:01", DEVICE_FEATURES_OFF="igmp-snooping")
        self.assertEqual(settings.validate(env)[0], [])


class AccessGroupTest(unittest.TestCase):
    def test_only_the_agents_access_groups_are_removed(self):
        have = ["ip access-group OPERATOR-IN in", "ip access-group UNIFI-ACL in", "ip helper-address 192.0.2.5"]
        self.assertEqual(cisco_l3.undo(have, []), ["no ip access-group UNIFI-ACL in", "no ip helper-address 192.0.2.5"])


if __name__ == "__main__":
    unittest.main()
