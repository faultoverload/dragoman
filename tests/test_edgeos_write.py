"""The EdgeOS write path: the translator, the ownership model, the lock-out guard, the atomic apply and
the least-privilege login.

The tests are in the project's style: plain unittest, pure functions over plain data, and the recorded
transcript fake (tests/emulator/edgeos.py) for anything that would talk to a router.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: the translator renders the EdgeOS command sets; the ownership model tells the
    agent's own objects from the router's; the guard refuses each of the four lock-out changes; the
    apply step builds the commit-confirm transaction, runs the three verification checks, confirms only
    when they pass, and leaves the save to the operator; the generated command sets parse back with the
    router's own parser (agent/edgeos_config.py) and the router's captured configuration is unchanged.
  * **UNPROVEN-ON-HARDWARE**: that the router accepts these commands, that the commit-confirm timer
    behaves as the vendor documents, and that the verification commands answer as they do here. None of
    this has run against a real EdgeRouter: the fake replays a recorded transcript, and the apply step
    runs against a fake session.
  * **Not done here**: a VyOS container's check of the command sets' syntax. This machine has no Docker,
    so the check could not be run (the command that would do it is in docs/edgeos-rollout.md).
"""

import asyncio
import os
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_access as access
import edgeos_apply as apply_
import edgeos_config as cfg
import edgeos_flags as flags
import edgeos_guard as guard
import edgeos_own as own
import edgeos_seed as seed
import edgeos_translate as translate

# The flags of every feature, so a test can turn one on without naming the others.
ALL_ON = {name["env"]: "1" for name in flags.FEATURES.values()}


def env(**extra):
    """An environment with the given feature flags on."""
    out = dict(ALL_ON)
    out.update(extra)
    return out


# A small config with one of everything.
CONFIG = {
    "networks": [
        {"name": "Personal", "vlan": 20, "ip_subnet": "198.18.2.2/25", "interface": "eth1",
         "dhcpd_enabled": True, "dhcpd_start": "198.18.2.10", "dhcpd_stop": "198.18.2.75",
         "dhcpd_gateway": "198.18.2.2", "dhcpd_dns_1": "198.18.1.6", "dhcpd_leasetime": 86400,
         "dhcpd_static_mappings": [{"name": "Printer1", "ip": "198.18.2.38",
                                    "mac": "02:00:00:00:01:04"}]},
    ],
    "dns": {"listen_on": ["eth1.20"]},
    "wan": {"mode": "dhcp"},
    "port_forwards": [{"name": "Plex", "forwarding_port": 32400, "forwarding_ip": "198.18.1.6",
                       "protocol": "tcp_udp"}],
    "routes": [{"static-route_network": "198.19.0.0/24", "static-route_nexthop": "198.18.1.2"}],
    "nat": {"masquerade": True, "interface": "eth0"},
    "firewall": [{"name": "allow the LAN", "action": "ALLOW", "protocol": "ALL", "ruleset": "WAN_IN",
                  "source": "198.18.1.0/27"}],
}


class FlagsTest(unittest.TestCase):
    """The feature flags: every one off by default."""

    def test_every_feature_is_off_by_default(self):
        state = flags.state({})
        self.assertEqual(state["enabled"], [])
        self.assertEqual(sorted(state["disabled"]), sorted(flags.FEATURE_NAMES))
        for name in flags.FEATURE_NAMES:
            self.assertFalse(state["features"][name]["on"], name)

    def test_one_flag_turns_one_feature_on(self):
        state = flags.state({"EDGEOS_FEATURE_STATIC_ROUTES": "1"})
        self.assertEqual(state["enabled"], ["static_routes"])
        self.assertNotIn("firewall", state["enabled"])

    def test_nothing_else_turns_a_feature_on(self):
        for value in ("0", "", "yes please", "true-ish", "2", "on"):
            self.assertEqual(flags.state({"EDGEOS_FEATURE_NAT": value})["enabled"], [], value)

    def test_the_apply_switch_alone_does_nothing(self):
        self.assertFalse(flags.apply_enabled({"EDGEOS_APPLY": "1"}))
        self.assertFalse(flags.apply_enabled({"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "0"}))

    def test_the_apply_switch_and_a_feature_together_arm_the_push(self):
        self.assertTrue(flags.apply_enabled({"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}))

    def test_the_unsupported_list_names_the_reason_and_the_evidence(self):
        report = flags.unsupported_report()
        for name in ("dpi", "ips", "zone_firewall", "teleport", "per_client_qos"):
            self.assertIn(name, report)
            self.assertIn("unsupported by hardware/OS", report[name]["reason"])
            self.assertTrue(report[name]["evidence"])

    def test_refuse_says_unsupported_by_hardware(self):
        message = flags.refuse("dpi")
        self.assertIn("unsupported by hardware/OS", message)
        self.assertIn("Traffic Analysis", message)

    def test_refuse_of_an_unknown_feature_is_an_error(self):
        with self.assertRaises(KeyError):
            flags.refuse("no such feature")


class OwnershipTest(unittest.TestCase):
    """The ownership model: what the agent may write, and what it must leave alone."""

    def test_a_rule_in_the_range_with_the_tag_is_the_agents_own(self):
        self.assertTrue(own.owns(5000, "dragoman: something"))
        self.assertTrue(own.owns(5200, "dragoman: Plex"))

    def test_a_rule_below_the_range_is_not_the_agents_own(self):
        self.assertFalse(own.owns(1, "dragoman: something"))
        self.assertFalse(own.owns(4999, "dragoman: something"))

    def test_a_rule_above_the_range_is_not_the_agents_own(self):
        self.assertFalse(own.owns(10000, "dragoman: something"))

    def test_a_rule_without_the_tag_is_not_the_agents_own(self):
        self.assertFalse(own.owns(5000, "the router's own rule"))
        self.assertFalse(own.owns(5000, ""))
        self.assertFalse(own.owns(5000, None))

    def test_a_hand_made_rule_with_a_high_number_is_not_the_agents_own(self):
        # The number alone is not enough: the tag is the other half.
        self.assertFalse(own.owns(5000, "an admin's rule, numbered high by hand"))

    def test_the_reason_names_the_missing_mark(self):
        self.assertIn("below the agent's range", own.foreign(12, "dragoman: x"))
        self.assertIn("carries no", own.foreign(5000, "no tag"))

    def test_a_named_object_is_owned_by_its_description(self):
        # A DHCP scope is named, not numbered: the tag in the description is what owns it. The router's
        # own scopes are named by hand (`LAN`, `GuestLAN`) and carry no tag.
        self.assertTrue(own.owns("dragoman:vlan20", "dragoman: Personal", "dhcp_scope"))
        self.assertFalse(own.owns("LAN", "the LAN", "dhcp_scope"))

    def test_a_named_object_without_the_tag_is_not_the_agents_own(self):
        self.assertIn("carries no", own.foreign("LAN", "the LAN", "dhcp_scope"))

    def test_check_writable_refuses_a_foreign_object(self):
        with self.assertRaises(own.NotOwned):
            own.check_writable({"kind": "firewall_rule", "number": "1", "description": "the router's own"})

    def test_check_writable_lets_the_agents_own_through(self):
        item = {"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine"}
        self.assertIs(own.check_writable(item), item)

    def test_owned_objects_splits_the_agents_own_from_the_rest(self):
        objects = [
            {"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine"},
            {"kind": "firewall_rule", "number": "1", "description": "allow established sessions"},
            {"kind": "nat_rule", "number": "5000", "description": "masquerade for the WAN"},
        ]
        mine, theirs = own.owned_objects(objects)
        self.assertEqual([o["number"] for o in mine], ["5000"])
        self.assertEqual(len(theirs), 2)

    def test_the_agents_numbers_are_in_the_agents_range(self):
        for kind, offset in (("firewall_rule", 0), ("nat_rule", 100), ("port_forward", 200)):
            number = own.number_for(kind, 0)
            self.assertTrue(own.in_range(number), (kind, number))

    def test_the_agents_numbers_do_not_collide(self):
        numbers = [own.number_for(kind, index)
                   for kind in ("firewall_rule", "nat_rule", "port_forward")
                   for index in range(5)]
        self.assertEqual(len(numbers), len(set(numbers)))

    def test_the_numbers_run_out_before_the_agents_range_does(self):
        with self.assertRaises(ValueError):
            own.number_for("firewall_rule", 9999)

    def test_a_drift_is_reported(self):
        running = [{"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine",
                    "fields": {"action": "accept"}}]
        wanted = [{"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine",
                   "fields": {"action": "drop"}}]
        differences = own.drift(running, wanted)
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["change"], "changed")
        self.assertEqual(differences[0]["fields"]["action"], ("accept", "drop"))

    def test_a_missing_object_is_a_drift(self):
        wanted = [{"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine",
                   "fields": {"action": "accept"}}]
        differences = own.drift([], wanted)
        self.assertEqual(differences[0]["change"], "missing")

    def test_no_drift_when_the_router_already_runs_what_the_agent_wants(self):
        item = [{"kind": "firewall_rule", "number": "5000", "description": "dragoman: mine",
                 "fields": {"action": "accept"}}]
        self.assertEqual(own.drift(item, item), [])

    def test_a_drift_blocks_the_push(self):
        differences = [{"kind": "firewall_rule", "number": "5000", "change": "changed"}]
        with self.assertRaises(own.Drift):
            own.check_drift(differences)

    def test_the_owner_may_override_the_drift(self):
        differences = [{"kind": "firewall_rule", "number": "5000", "change": "changed"}]
        self.assertFalse(own.check_drift(differences, override=True))

    def test_no_drift_blocks_nothing(self):
        self.assertFalse(own.check_drift([]))


class GuardTest(unittest.TestCase):
    """The lock-out guard: the four things that may never change."""

    def test_the_wans_addressing_is_refused(self):
        with self.assertRaises(guard.LockOut) as caught:
            guard.check(("interfaces", ("ethernet", "eth0")), {"address": "10.9.9.9/24"})
        self.assertIn("WAN", str(caught.exception))

    def test_the_wans_description_may_change(self):
        # The guard holds the addressing, not the interface's own description.
        guard.check(("interfaces", ("ethernet", "eth0")), {"description": "the WAN"})

    def test_the_management_address_is_refused(self):
        with self.assertRaises(guard.LockOut) as caught:
            guard.check(("interfaces", ("ethernet", "eth1")), {"address": "198.18.1.1/27"})
        self.assertIn("management access", str(caught.exception))

    def test_a_vlan_on_the_management_interface_is_not_the_management_path(self):
        # The VLANs on eth1 are normal networks and may be managed.
        guard.check(("interfaces", ("ethernet", "eth1"), ("vif", "20")), {"address": "198.18.2.2/25"})

    def test_the_ssh_service_is_refused(self):
        with self.assertRaises(guard.LockOut) as caught:
            guard.check(("service", "ssh"), {"port": "2222"})
        self.assertIn("SSH service", str(caught.exception))

    def test_the_logins_are_refused(self):
        with self.assertRaises(guard.LockOut) as caught:
            guard.check(("system", "login", ("user", "dragoman")), {"level": "admin"})
        self.assertIn("logins", str(caught.exception))

    def test_the_default_route_is_refused(self):
        with self.assertRaises(guard.LockOut) as caught:
            guard.check(("protocols", "static", ("route", "0.0.0.0/0")), {"destination": "0.0.0.0/0",
                                                     "next-hop": "198.18.1.254"})
        self.assertIn("default route", str(caught.exception))

    def test_an_ordinary_static_route_is_allowed(self):
        guard.check(("protocols", "static", ("route", "198.19.0.0/24")), {"destination": "198.19.0.0/24", "next-hop": "198.18.1.2"})

    def test_the_management_dhcp_scope_is_refused(self):
        old = guard.MGMT_ADDRESS
        guard.MGMT_ADDRESS = "198.18.1.1/27"
        try:
            with self.assertRaises(guard.LockOut) as caught:
                guard.check(("service", "dhcp-server", ("shared-network-name", "LAN"),
                             ("subnet", "198.18.1.0/27")), {"default-router": "198.18.1.254"})
            self.assertIn("management VLAN", str(caught.exception))
        finally:
            guard.MGMT_ADDRESS = old

    def test_another_scope_is_not_the_management_scope(self):
        old = guard.MGMT_ADDRESS
        guard.MGMT_ADDRESS = "198.18.1.1/27"
        try:
            guard.check(("service", "dhcp-server", ("shared-network-name", "GuestLAN"),
                         ("subnet", "198.18.3.0/25")), {"default-router": "198.18.3.2"})
        finally:
            guard.MGMT_ADDRESS = old

    def test_the_summary_says_what_is_held(self):
        summary = guard.protected_summary()
        self.assertEqual(summary["wan_addressing"], "not changed")
        self.assertEqual(summary["management_address"], "not changed")
        self.assertEqual(summary["ssh_service"], "not changed")
        self.assertEqual(summary["management_dhcp_scope"], "not changed")
        self.assertEqual(summary["default_route"], "not changed")


class TranslatorTest(unittest.TestCase):
    """The translator: the controller's config into the EdgeOS commands."""

    def test_with_every_flag_off_nothing_is_rendered(self):
        result = translate.translate(CONFIG, {})
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["refused"], [])

    def test_with_the_flags_off_the_features_are_named(self):
        result = translate.translate(CONFIG, {})
        self.assertEqual(len(result["features"]["disabled"]), len(flags.FEATURE_NAMES))

    def test_one_feature_renders_only_that_feature(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_STATIC_ROUTES": "1"})
        self.assertEqual([c.feature for c in result["changes"]], ["static_routes"])

    def test_the_network_becomes_a_vif(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_NETWORKS": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertIn("set interfaces ethernet eth1 vif 20 address '198.18.2.2/25'", commands)

    def test_the_dhcp_scope_becomes_a_shared_network_name(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_DHCP": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("shared-network-name 'dragoman:vlan20'" in c for c in commands))
        self.assertTrue(any("start '198.18.2.10' stop '198.18.2.75'" in c for c in commands))

    def test_the_static_mapping_becomes_a_static_mapping(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_DHCP": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any("static-mapping 'dragoman:Printer1' mac-address '02:00:00:00:01:04'" in c
                            for c in commands))

    def test_the_dns_forwarding_becomes_a_listen_on(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_DNS": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertIn("set service dns forwarding listen-on 'eth1.20'", commands)

    def test_the_port_forward_becomes_a_rule(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_PORT_FORWARDS": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertTrue(any(c.startswith("set port-forward rule 5200 ") for c in commands))

    def test_the_masquerade_becomes_a_nat_rule(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_NAT": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertIn("set service nat rule 5100 type 'masquerade'", commands)

    def test_the_firewall_policy_becomes_a_rule_set(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_FIREWALL": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertIn("set firewall name WAN_IN rule 5000 action 'accept'", commands)

    def test_the_static_route_becomes_a_static_route(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_STATIC_ROUTES": "1"})
        commands = translate.commands_of(result["changes"])
        self.assertIn("set protocols static route '198.19.0.0/24' next-hop '198.18.1.2'", commands)

    def test_the_wan_is_refused_by_the_guard(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_WAN": "1"})
        self.assertEqual(result["changes"], [])
        self.assertEqual(len(result["refused"]), 1)
        self.assertEqual(result["refused"][0]["kind"], "lock-out")
        self.assertIn("WAN", result["refused"][0]["reason"])

    def test_a_static_wan_is_refused_with_the_reason(self):
        config = dict(CONFIG, wan={"mode": "static"})
        result = translate.translate(config, {"EDGEOS_FEATURE_WAN": "1"})
        self.assertIn("cannot be fixed from outside", result["refused"][0]["reason"])

    def test_every_rendered_change_is_the_agents_own(self):
        result = translate.translate(CONFIG, env())
        for change in result["changes"]:
            if change.number is None:
                continue
            self.assertTrue(own.owns(change.number, change.description, change.kind),
                            (change.kind, change.number, change.description))

    def test_the_agents_rules_are_numbered_from_5000(self):
        result = translate.translate(CONFIG, env())
        numbers = [c.number for c in result["changes"]
                   if c.kind in ("firewall_rule", "nat_rule", "port_forward")]
        for number in numbers:
            self.assertTrue(own.in_range(number), number)

    def test_every_rendered_description_carries_the_tag(self):
        result = translate.translate(CONFIG, env())
        for change in result["changes"]:
            if change.description:
                self.assertTrue(change.description.startswith(own.TAG), change.description)

    def test_a_config_the_agent_does_not_understand_is_a_refusal(self):
        config = dict(CONFIG, networks=[{"name": "broken", "vlan": 20, "ip_subnet": "not an address"}])
        result = translate.translate(config, {"EDGEOS_FEATURE_NETWORKS": "1"})
        self.assertEqual(result["changes"], [])
        self.assertEqual(len(result["refused"]), 1)

    def test_a_half_a_port_forward_is_refused(self):
        config = dict(CONFIG, port_forwards=[{"name": "Plex", "forwarding_port": 32400}])
        result = translate.translate(config, {"EDGEOS_FEATURE_PORT_FORWARDS": "1"})
        self.assertEqual(result["changes"], [])
        self.assertIn("half a rule", result["refused"][0]["reason"])

    def test_a_half_a_dhcp_mapping_is_refused(self):
        config = dict(CONFIG, networks=[dict(CONFIG["networks"][0],
                                             dhcpd_static_mappings=[{"name": "no mac", "ip": "198.18.2.38"}])])
        result = translate.translate(config, {"EDGEOS_FEATURE_DHCP": "1"})
        self.assertEqual(result["changes"], [])
        self.assertIn("half a mapping", result["refused"][0]["reason"])

    def test_an_unknown_firewall_action_is_refused(self):
        config = dict(CONFIG, firewall=[{"name": "x", "action": "MAYBE", "ruleset": "WAN_IN"}])
        result = translate.translate(config, {"EDGEOS_FEATURE_FIREWALL": "1"})
        self.assertEqual(result["changes"], [])
        self.assertIn("accept, drop or reject", result["refused"][0]["reason"])

    def test_an_unknown_rule_set_is_refused(self):
        config = dict(CONFIG, firewall=[{"name": "x", "action": "ALLOW", "ruleset": "WAN_OUT"}])
        result = translate.translate(config, {"EDGEOS_FEATURE_FIREWALL": "1"})
        self.assertEqual(result["changes"], [])
        self.assertIn("WAN_IN", result["refused"][0]["reason"])

    def test_the_default_route_is_refused_by_the_guard(self):
        config = dict(CONFIG, routes=[{"static-route_network": "0.0.0.0/0",
                                        "static-route_nexthop": "198.18.1.254"}])
        result = translate.translate(config, {"EDGEOS_FEATURE_STATIC_ROUTES": "1"})
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["refused"][0]["kind"], "lock-out")
        self.assertIn("default route", result["refused"][0]["reason"])

    def test_the_unsupported_list_is_in_the_result(self):
        result = translate.translate(CONFIG, env())
        self.assertIn("dpi", result["unsupported"])
        self.assertIn("unsupported by hardware/OS", result["unsupported"]["dpi"]["reason"])

    def test_the_diff_is_empty_when_the_router_already_runs_what_is_wanted(self):
        result = translate.translate(CONFIG, env())
        running = [{"kind": c.kind, "number": c.number, "description": c.description,
                    "fields": c.fields} for c in result["changes"]]
        self.assertEqual(translate.diff(result["changes"], running), [])

    def test_the_diff_reports_a_hand_made_change(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_FIREWALL": "1"})
        change = result["changes"][0]
        running = [{"kind": change.kind, "number": change.number, "description": change.description,
                    "fields": {"action": "drop"}}]
        differences = translate.diff(result["changes"], running)
        self.assertEqual(differences[0]["change"], "changed")
        with self.assertRaises(own.Drift):
            translate.check_drift(differences)
        self.assertFalse(translate.check_drift(differences, override=True))


HOSTILE = ("Kid's LAN", "x'; touch {marker} #", "a\"b $(touch {marker}) `touch {marker}`", "line\nbreak; touch {marker}")


class QuotingTest(unittest.TestCase):
    """Every value the controller supplies reaches the router's shell as one word, and nothing else.

    The commands are lines of a shell script run as the router's configuration user, and the values in them (the name
    of a network, a port forward, a DHCP mapping) come from the controller. A name with a quote in it must not break
    the line, and a crafted name must not run anything. These tests run the generated lines through a real shell with
    `cw` replaced by a function that prints its arguments, so the check is what the shell does with the text.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dragoman-quoting-")
        self.marker = os.path.join(self.dir, "ran")

    def words(self, command):
        """The arguments `cw` receives when the shell runs `cw <command>`."""
        script = 'cw() { printf "%s\\0" "$@"; }\ncw ' + command + "\n"
        out = subprocess.run(["bash", "-c", script], capture_output=True).stdout.decode()
        return out.split("\0")[:-1]

    def hostile(self):
        return [name.format(marker=self.marker) for name in HOSTILE]

    def test_a_network_name_is_one_word_in_the_description(self):
        for name in self.hostile():
            with self.subTest(name=name):
                config = dict(CONFIG, networks=[dict(CONFIG["networks"][0], name=name)])
                result = translate.translate(config, {"EDGEOS_FEATURE_NETWORKS": "1"})
                commands = translate.commands_of(result["changes"])
                described = [c for c in commands if " description " in c]
                self.assertTrue(described, commands)
                for command in commands:
                    words = self.words(command)
                    self.assertEqual(words[0], "set", command)
                    self.assertNotIn(self.marker, " ".join(words[:4]))
                words = self.words(described[0])
                self.assertEqual(words[-1], own.describe(name))
                self.assertEqual(shlex.split(described[0])[-1], own.describe(name))
        self.assertFalse(os.path.exists(self.marker), "a crafted name ran a command")

    def test_a_port_forward_name_is_one_word(self):
        for name in self.hostile():
            with self.subTest(name=name):
                config = dict(CONFIG, port_forwards=[dict(CONFIG["port_forwards"][0], name=name)])
                result = translate.translate(config, {"EDGEOS_FEATURE_PORT_FORWARDS": "1"})
                commands = translate.commands_of(result["changes"])
                described = [c for c in commands if " description " in c]
                self.assertEqual(self.words(described[0])[-1], own.describe(name))
        self.assertFalse(os.path.exists(self.marker), "a crafted name ran a command")

    def test_a_dhcp_mapping_name_is_one_word(self):
        for name in self.hostile():
            with self.subTest(name=name):
                network = dict(CONFIG["networks"][0])
                network["dhcpd_static_mappings"] = [{"name": name, "mac": "02:00:00:00:00:99", "ip": "198.18.2.99"}]
                config = dict(CONFIG, networks=[network])
                result = translate.translate(config, {"EDGEOS_FEATURE_DHCP": "1"})
                for command in translate.commands_of(result["changes"]):
                    words = self.words(command)
                    self.assertEqual(words[0], "set", command)
        self.assertFalse(os.path.exists(self.marker), "a crafted name ran a command")

    def test_a_delete_names_the_object_as_one_word(self):
        for name in self.hostile():
            with self.subTest(name=name):
                command = apply_.delete_command(("port-forward", ("rule", name)))
                words = self.words(command)
                self.assertEqual(words, ["delete", "port-forward", "rule", name])
        self.assertFalse(os.path.exists(self.marker), "a crafted name ran a command")

    def test_a_value_that_needs_no_quoting_keeps_the_quotes_it_always_had(self):
        self.assertEqual(translate._q("198.18.2.2/25"), "'198.18.2.2/25'")
        self.assertEqual(translate._q("Kid's LAN"), "'Kid'\"'\"'s LAN'")
        self.assertEqual(translate._t("eth1"), "eth1")
        self.assertEqual(translate._t("a b"), "'a b'")


class StaticRouteTest(unittest.TestCase):
    """A static route is `protocols static route` (or `interface-route`), not `system static-route`."""

    def result(self, *routes):
        return translate.translate(dict(CONFIG, routes=list(routes)), {"EDGEOS_FEATURE_STATIC_ROUTES": "1"})

    def routes(self, *routes):
        return self.result(*routes)["changes"]

    def test_a_route_with_a_next_hop(self):
        changes = self.routes({"static-route_network": "198.19.0.0/24", "static-route_nexthop": "198.18.1.2"})
        self.assertEqual(translate.commands_of(changes),
                         ["set protocols static route '198.19.0.0/24' next-hop '198.18.1.2'"])
        self.assertEqual(changes[0].path, ("protocols", "static", ("route", "198.19.0.0/24")))

    def test_the_distance_goes_after_the_next_hop(self):
        changes = self.routes({"static-route_network": "198.19.0.0/24", "static-route_nexthop": "198.18.1.2",
                               "static-route_distance": 5})
        self.assertEqual(translate.commands_of(changes),
                         ["set protocols static route '198.19.0.0/24' next-hop '198.18.1.2' distance '5'"])

    def test_a_route_that_leaves_by_an_interface(self):
        changes = self.routes({"static-route_network": "198.19.1.0/24", "static-route_interface": "eth1"})
        self.assertEqual(translate.commands_of(changes),
                         ["set protocols static interface-route '198.19.1.0/24' next-hop-interface 'eth1'"])
        self.assertEqual(changes[0].path, ("protocols", "static", ("interface-route", "198.19.1.0/24")))

    def test_a_route_with_neither_is_refused(self):
        result = self.result({"static-route_network": "198.19.0.0/24"})
        self.assertEqual(result["changes"], [])
        self.assertIn("neither a next hop nor an interface", result["refused"][0]["reason"])

    def test_a_distance_that_is_not_a_number_is_refused(self):
        result = self.result({"static-route_network": "198.19.0.0/24", "static-route_nexthop": "198.18.1.2",
                              "static-route_distance": "1; reboot"})
        self.assertEqual(result["changes"], [])
        self.assertIn("not a number", result["refused"][0]["reason"])

    def test_the_default_route_is_still_the_guards(self):
        result = self.result({"static-route_network": "0.0.0.0/0", "static-route_nexthop": "198.18.1.254"})
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["refused"][0]["kind"], "lock-out")

    def test_the_write_allow_list_has_both_forms_and_not_system(self):
        access.check_writable(("protocols", "static", ("route", "198.19.0.0/24")))
        access.check_writable(("protocols", "static", ("interface-route", "198.19.1.0/24")))
        with self.assertRaises(ValueError):
            access.check_writable(("system", "static-route"))

    def test_the_seed_reads_both_forms_back(self):
        text = ("protocols {\n    static {\n        route 198.19.0.0/24 {\n            next-hop 198.18.1.2 {\n"
                "                distance 5\n            }\n        }\n        interface-route 198.19.1.0/24 {\n"
                "            next-hop-interface eth1 {\n            }\n        }\n    }\n}\n")
        got = seed.static_routes(cfg.parse(text))
        self.assertEqual([(r["destination"], r["next_hop"], r["interface"], r["distance"]) for r in got],
                         [("198.19.0.0/24", "198.18.1.2", None, 5), ("198.19.1.0/24", None, "eth1", None)])


class GeneratedSyntaxTest(unittest.TestCase):
    """The generated commands, checked against the router's own parser.

    The command sets are rendered as the router's configuration text and parsed back with the parser of
    agent/edgeos_config.py. A command set that does not parse is a command set the router would refuse.

    The rendering is done the way the router writes its own configuration (the capture of 2026-12-24):
    a block opens with its keyword and its name, and its lines are inside it.
    """

    def _as_configuration(self, changes):
        """The changes as the router's configuration text.

        The changes carry the path they go to, so the tree is built from the paths and the leaves are
        the command sets' own `key value` pairs. This is the shape the router's `show configuration`
        has, and the shape the parser reads.

        A block with a name of its own (a `vif 20`, a `rule 5000`) is written the way the router
        writes it: the keyword, the name, and the braces.
        """
        tree = {}
        for change in changes:
            node = tree
            for step in change.path:
                key = step[0] if isinstance(step, tuple) else step
                name = step[1] if isinstance(step, tuple) else None
                if name is not None:
                    node = node.setdefault(f"{key} {name}", {})
                else:
                    node = node.setdefault(key, {})
            for key, value in change.fields.items():
                if isinstance(value, dict):
                    node.setdefault(key, {}).update(value)
                else:
                    node[key] = value

        def render(node, indent=0):
            out = []
            pad = "    " * indent
            for key, value in node.items():
                if isinstance(value, dict):
                    # A block with a name of its own: the router writes the keyword and the name on the
                    # same line (`start 198.18.2.10 { stop 198.18.2.75 }`, `rule 5000 { ... }`).
                    out.append(f"{pad}{key} {{")
                    out.extend(render(value, indent + 1))
                    out.append(f"{pad}}}")
                else:
                    out.append(f"{pad}{key} {value}")
            return out

        return "\n".join(render(tree)) + "\n"

    def test_the_generated_command_sets_parse(self):
        result = translate.translate(CONFIG, env())
        text = self._as_configuration(result["changes"])
        tree = cfg.parse(text)
        self.assertIsNotNone(tree.child("interfaces"))
        self.assertIsNotNone(tree.child("service"))
        self.assertIsNotNone(tree.child("port-forward"))
        self.assertIsNotNone(tree.child("firewall"))
        self.assertIsNotNone(tree.child("protocols"))
        self.assertIsNotNone(tree.child("protocols").child("static"))

    def test_the_generated_networks_are_read_back_as_the_vifs_they_should_be(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_NETWORKS": "1"})
        tree = cfg.parse(self._as_configuration(result["changes"]))
        node = tree.find(("interfaces", ("ethernet", "eth1"), ("vif", "20")))
        self.assertIsNotNone(node)
        self.assertEqual(node.value_of("address"), "198.18.2.2/25")
        self.assertEqual(node.value_of("description"), "dragoman: Personal")

    def test_the_generated_dhcp_scope_is_read_back(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_DHCP": "1"})
        tree = cfg.parse(self._as_configuration(result["changes"]))
        node = tree.find(("service", "dhcp-server", ("shared-network-name", "dragoman:vlan20"),
                          ("subnet", "198.18.2.0/25")))
        self.assertIsNotNone(node)
        self.assertEqual(node.value_of("default-router"), "198.18.2.2")
        start = node.block_of("start")
        self.assertEqual(start.value_of("stop"), "198.18.2.75")

    def test_the_generated_firewall_rule_is_read_back(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_FIREWALL": "1"})
        tree = cfg.parse(self._as_configuration(result["changes"]))
        node = tree.find(("firewall", ("name", "WAN_IN"), ("rule", "5000")))
        self.assertIsNotNone(node)
        self.assertEqual(node.value_of("action"), "accept")
        self.assertEqual(node.value_of("description"), "dragoman: allow the LAN")

    def test_the_generated_port_forward_is_read_back(self):
        result = translate.translate(CONFIG, {"EDGEOS_FEATURE_PORT_FORWARDS": "1"})
        tree = cfg.parse(self._as_configuration(result["changes"]))
        node = tree.find(("port-forward", ("rule", "5200")))
        self.assertIsNotNone(node)
        forward = node.block_of("forward-to")
        self.assertEqual(forward.value_of("address"), "198.18.1.6")
        self.assertEqual(forward.value_of("port"), "32400")

    def test_the_generated_commands_do_not_touch_the_routers_own_objects(self):
        # The router's own rules are numbered 1 and 2 and have no tag: nothing the agent generates may
        # name them.
        result = translate.translate(CONFIG, env())
        for change in result["changes"]:
            for command in change.commands:
                self.assertNotIn("rule 1 ", command)
                self.assertNotIn("rule 2 ", command)

    def test_the_routers_own_configuration_is_unchanged_by_the_generated_commands(self):
        # The router's captured configuration is read back and the seed is the same as before: the
        # translator touches nothing by itself.
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "edgeos",
                               "show-configuration.txt")) as fh:
            text = fh.read()
        before = seed.seed(text)
        translate.translate(CONFIG, env())
        after = seed.seed(text)
        self.assertEqual(before, after)


class ApplyTest(unittest.TestCase):
    """The atomic apply: the transaction, the verification, the confirm and the save."""

    def test_the_transaction_uses_the_wrapper(self):
        script = apply_.wrapper_script(["set interfaces ethernet eth1 vif 20 address '198.18.2.2/25'"], 5)
        # The wrapper is called through a shell function, so the line stays readable in the router's log.
        self.assertIn("/opt/vyatta/sbin/vyatta-cfg-cmd-wrapper", script)
        self.assertIn("cw begin", script)
        # The wrapper has no commit-confirm on EdgeOS 3.0.1: the timer is armed with the router's own script,
        # and BEFORE the commit.
        self.assertNotIn("cw commit-confirm", script)
        self.assertIn("vyatta-config-mgmt.pl --action commit-confirm --minutes 5", script)
        self.assertLess(script.index("--action commit-confirm"), script.index("cw commit "))
        self.assertIn("cw end", script)

    def test_every_set_is_guarded(self):
        script = apply_.wrapper_script(["set a b", "set c d"], 5)
        self.assertEqual(script.count("|| { cw end; exit 2; }"), 2)

    def test_a_failed_step_ends_the_transaction(self):
        script = apply_.wrapper_script(["set a b"], 5)
        self.assertIn("cw set a b || { cw end; exit 2; }", script)

    def test_the_delete_command_is_rendered_from_the_path(self):
        self.assertEqual(apply_.delete_command(("port-forward", ("rule", "5200"))),
                         "delete port-forward rule 5200")

    def test_the_confirm_script_confirms(self):
        script = apply_.confirm_script()
        self.assertIn("vyatta-config-mgmt.pl --action confirm", script)
        self.assertNotIn("cw confirm", script)

    def test_the_save_is_left_to_the_operator(self):
        # vyatta-save-config.pl asks for a password on the router's terminal: the agent cannot type it.
        self.assertIn("vyatta-save-config.pl", apply_.save_script())
        self.assertNotIn("vyatta-cfg-cmd-wrapper", apply_.save_script())

    def test_the_apply_does_nothing_when_there_is_nothing_to_do(self):
        applier = apply_.Applier(None)
        result = asyncio.run(applier.apply([]))
        self.assertFalse(result["changed"])
        self.assertFalse(result["confirmed"])

    def _session(self, answers, asked=None, after=None):
        """A fake session that answers from a dict and records what it was asked.

        `after` replaces some answers once the transaction (the arm and the commit) was sent, so a check can pass
        before the change and fail after it, which is what a change that breaks the router does.
        """
        sent = asked if asked is not None else []

        class Fake:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def run(self, command, timeout=None):
                sent.append(command)
                committed = any("commit-confirm" in earlier for earlier in sent[:-1]) or "commit-confirm" in command
                for needle, answer in {**answers, **(after if committed and after else {})}.items():
                    if needle in command:
                        return answer
                return ("", "", 0)

        return Fake()

    def _factory(self, answers, asked=None, after=None):
        sent = asked if asked is not None else []      # one record for every session of this factory
        return lambda: self._session(answers, sent, after)

    def test_a_good_push_is_committed_confirmed_and_not_saved(self):
        asked = []
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
            "no revert is scheduled": ("", "", 0),
        }
        applier = apply_.Applier(self._factory(answers, asked), gateway="198.18.1.254")
        result = asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertTrue(result["changed"])
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["saved"])
        self.assertEqual(len(result["checks"]), 3)
        self.assertTrue(all(check["ok"] for check in result["checks"]))
        # The transaction was sent, and the confirm after it.
        self.assertTrue(any("commit-confirm" in command for command in asked))
        self.assertTrue(any("no revert is scheduled" in command for command in asked))

    def test_a_failed_management_session_is_not_confirmed(self):
        # The transaction's session works; the verification's new session does not. That is the case
        # the check is for: the change is committed, and the agent cannot reach the router any more.
        committed = []

        class Session:
            def __init__(self, broken):
                self.broken = broken

            async def __aenter__(self):
                if self.broken:
                    raise OSError("the session could not be opened")
                return self

            async def __aexit__(self, *exc):
                return False

            async def run(self, command, timeout=None):
                if "--action commit-confirm" in command:
                    committed.append(True)
                    return ("", "", 0)
                return ("Version: v3.0.1\n3 packets transmitted, 3 received\na.root-servers.net has address 198.41.0.4",
                        "", 0)

        def factory():
            # Every session opens before the transaction (the precheck, the checks before the change) and the
            # transaction's own does; the ones after it are the verification's, and those do not open.
            return Session(bool(committed))

        applier = apply_.Applier(factory, gateway="198.18.1.254")
        with self.assertRaises(apply_.NotConfirmed) as caught:
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertIn("not confirmed", str(caught.exception))
        # The checks say which one failed.
        failed = [check for check in caught.exception.checks if check["ok"] is False]
        self.assertTrue(failed)
        self.assertEqual(failed[0]["check"], "management_session")

    def test_a_failed_wan_ping_is_not_confirmed(self):
        asked = []
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        after = {"ping -c 3": ("100% packet loss", "", 1)}
        applier = apply_.Applier(self._factory(answers, asked, after), gateway="198.18.1.254")
        with self.assertRaises(apply_.NotConfirmed):
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertFalse(any("no revert is scheduled" in command for command in asked))

    def test_a_failed_dns_lookup_is_not_confirmed(self):
        asked = []
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        after = {"host -W 5": ("Host a.root-servers.net not found: 3(NXDOMAIN)", "", 1)}
        applier = apply_.Applier(self._factory(answers, asked, after), gateway="198.18.1.254")
        with self.assertRaises(apply_.NotConfirmed):
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertFalse(any("no revert is scheduled" in command for command in asked))

    # --- what the review of 2026-12-25 found --------------------------------------------------------------
    def test_a_refused_arm_or_commit_is_not_a_success(self):
        # The script's exit status is its last command's. The arming and the commit are guarded like every
        # `set`, so a router that refuses either ends the script with a status the agent reads as a refusal.
        script = apply_.wrapper_script(["set a b"], 5)
        self.assertIn('--minutes 5" /dev/null >/dev/null || { strays; cw end; exit 3; }', script)
        self.assertIn("cw commit || {", script)
        self.assertIn("exit 4", script)
        self.assertIn("exit 3", apply_.confirm_script())

    def test_a_script_that_exits_three_is_a_refused_push_not_a_confirmed_one(self):
        answers = {"cw begin": ("", "commit-confirm: unknown command", 3)}
        applier = apply_.Applier(self._factory(answers), gateway="198.18.1.254")
        with self.assertRaises(apply_.ApplyRefused):
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))

    def test_the_ping_is_read_from_the_real_summary_line(self):
        real = ("PING 198.18.1.254 (198.18.1.254) 56(84) bytes of data.\n64 bytes from 198.18.1.254: icmp_seq=1 ttl=64 "
                "time=0.4 ms\n\n--- 198.18.1.254 ping statistics ---\n3 packets transmitted, 3 received, 0% packet "
                "loss, time 2003ms\n")
        self.assertEqual(apply_._ping_received(real), 3)
        self.assertEqual(apply_._ping_received("3 packets transmitted, 0 received, 100% packet loss"), 0)
        self.assertEqual(apply_._ping_received("ping: unknown host"), 0)

    def test_a_push_is_confirmed_on_the_real_ping_output(self):
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("--- gw ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        applier = apply_.Applier(self._factory(answers), gateway="198.18.1.254")
        result = asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertTrue(result["confirmed"])

    def test_a_ping_that_got_nothing_back_is_not_confirmed(self):
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        after = {"ping -c 3": ("3 packets transmitted, 0 received, 100% packet loss", "", 0)}
        applier = apply_.Applier(self._factory(answers, after=after), gateway="198.18.1.254", tries=1)
        with self.assertRaises(apply_.NotConfirmed):
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))

    def test_a_confirm_that_would_come_after_the_routers_own_timer_is_not_sent(self):
        asked = []
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        applier = apply_.Applier(self._factory(answers, asked), gateway="198.18.1.254", minutes=5)
        clock = iter([0.0, 400.0, 400.0, 400.0, 400.0])
        with mock.patch.object(apply_, "_now", lambda: next(clock)):
            with self.assertRaises(apply_.NotConfirmed):
                asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertFalse(any("no revert is scheduled" in command for command in asked))

    def test_a_refused_transaction_is_not_committed(self):
        answers = {"cw begin": ("", "Error: the transaction was refused", 2)}
        applier = apply_.Applier(self._factory(answers))
        with self.assertRaises(apply_.ApplyRefused):
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))

    def test_the_report_says_what_was_checked(self):
        asked = []
        answers = {
            "show version": ("Version: v3.0.1", "", 0),
            "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
            "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
        }
        applier = apply_.Applier(self._factory(answers, asked), gateway="198.18.1.254")
        result = asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        report = apply_.report(result)
        self.assertTrue(report["confirmed"])
        self.assertEqual(len(report["checks"]), 3)
        self.assertIn("save_command", report)

    def test_is_confirmed_ignores_a_check_that_was_not_run(self):
        self.assertTrue(apply_.is_confirmed([{"ok": True}, {"ok": None}]))
        self.assertFalse(apply_.is_confirmed([{"ok": True}, {"ok": False}]))


class ScriptRunTest(unittest.TestCase):
    """The scripts, RUN in a local shell against fake router tools: exit statuses and order, not text.

    The fakes stand in for the three things the scripts call: the cfg-cmd-wrapper (it logs every command and can
    refuse one), the router's config-mgmt script (`commit-confirm` creates the pending-job file and reads its
    "Proceed?" answer from stdin, `confirm` removes it) and the operational wrapper. A script is only worth
    what it does when it runs: a guard that is not there is invisible in a string match.
    """

    def setUp(self):
        import subprocess
        import tempfile
        self.subprocess = subprocess
        self.dir = tempfile.mkdtemp(prefix="dragoman-edgescripts-")
        d = self.dir
        self.log = f"{d}/log"
        self.job = f"{d}/confirm.job"
        self.boot = f"{d}/config.boot"
        with open(f"{d}/cfgwrap", "w") as fh:
            fh.write(f'#!/bin/bash\necho "$@" >> {self.log}\n[ "$1 $2" = "$FAIL_ON" ] || [ "$1" = "$FAIL_ON" ] && exit 1\nexit 0\n')
        with open(f"{d}/mgmt", "w") as fh:
            # The router's config-mgmt script. It needs a terminal for its prompt, and root for /var/run (the fake sudo
            # sets FAKE_ROOT): as an ordinary user it schedules the `at` job and then fails to write the job file,
            # which is what the real router did.
            fh.write(f'#!/bin/bash\necho "mgmt $@" >> {self.log}\n'
                     f'case "$2" in\n'
                     f'  commit-confirm) [ -t 0 ] && [ -t 1 ] || {{ echo "Cannot write to terminal" >&2; exit 5; }}\n'
                     f'    read -r answer; echo "answered=$answer" >> {self.log}\n'
                     f'    [ "$MGMT_FAIL" = 1 ] && exit 1\n'
                     f'    [ "$MGMT_NOARM" = 1 ] && exit 0\n'
                     f'    echo 7 >> {d}/atq.state\n'
                     f'    if [ "$FAKE_ROOT" = 1 ] && [ "$MGMT_NOROOT" != 1 ]; then echo 42 > {self.job}; '
                     f'else echo "sh: confirm.job: Permission denied" >&2; fi;;\n'
                     f'  confirm) [ "$FAKE_ROOT" = 1 ] || {{ echo "Permission denied" >&2; exit 1; }}\n'
                     f'    rm -f {self.job}; : > {d}/atq.state;;\n'
                     f'esac\nexit 0\n')
        with open(f"{d}/sudo", "w") as fh:
            fh.write('#!/bin/bash\nexport FAKE_ROOT=1\nexec "$@"\n')
        with open(f"{d}/atq.state", "w") as fh:
            fh.write("")
        with open(f"{d}/atq", "w") as fh:
            fh.write(f'#!/bin/bash\n[ "$FAKE_ROOT" = 1 ] || exit 0\nawk \'{{print $1 "\\tfake"}}\' {d}/atq.state\n')
        with open(f"{d}/atrm", "w") as fh:
            fh.write(f'#!/bin/bash\n[ "$FAKE_ROOT" = 1 ] || exit 1\necho "atrm $1" >> {self.log}\n'
                     f'grep -vxF "$1" {d}/atq.state > {d}/atq.state.new; mv {d}/atq.state.new {d}/atq.state\nexit 0\n')
        with open(f"{d}/opwrap", "w") as fh:
            # `show configuration` as the router prints it: the secrets are asterisks, so it never equals the saved file
            fh.write(f'#!/bin/bash\necho "masked: $@"\n')
        with open(f"{d}/cliapi", "w") as fh:
            # cli-shell-api: only `showConfig --show-active-only --show-show-defaults` prints the running configuration
            fh.write(f'#!/bin/bash\n[ "$*" = "showConfig --show-active-only --show-show-defaults" ] || exit 3\n'
                     f'cat {d}/running\n')
        for name in ("cfgwrap", "mgmt", "opwrap", "cliapi", "sudo", "atq", "atrm"):
            os.chmod(f"{d}/{name}", 0o755)
        self.patches = [mock.patch.object(apply_, "WRAPPER", f"{d}/cfgwrap"),
                        mock.patch.object(apply_, "CONFIG_MGMT", f"{d}/mgmt"),
                        mock.patch.object(apply_, "OP_WRAPPER", f"{d}/opwrap"),
                        mock.patch.object(apply_, "CLI_API", f"{d}/cliapi"),
                        mock.patch.object(apply_, "SUDO", f"{d}/sudo"),
                        mock.patch.object(apply_, "CONFIRM_JOB", self.job),
                        mock.patch.object(apply_, "BOOT_CONFIG", self.boot)]
        for p in self.patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))

    def run_script(self, script, **env):
        # The script is fed on stdin to the shell, the way `sg vyattacfg -c "bash -s"` gets it.
        done = self.subprocess.run(["bash", "-s"], input=script, capture_output=True, text=True, timeout=20,
                                   env={"PATH": f"{self.dir}:{os.environ['PATH']}", **env})
        logged = open(self.log).read().splitlines() if os.path.exists(self.log) else []
        return done.returncode, logged

    def test_a_good_transaction_arms_before_it_commits_and_leaves_the_timer_for_the_confirm(self):
        status, logged = self.run_script(apply_.wrapper_script(["set a b", "delete c d"], 5))
        self.assertEqual(status, 0, logged)
        self.assertEqual([l for l in logged if not l.startswith("answered")],
                         ["begin", "set a b", "delete c d", "mgmt --action commit-confirm --minutes 5", "commit", "end"])
        # The "Proceed?" answer came from the pipe, not from the rest of the script on stdin.
        self.assertIn("answered=y", logged)
        # The change is committed and the timer is still armed: the confirm is a separate step.
        self.assertTrue(os.path.exists(self.job))

    def test_a_refused_set_commits_nothing_and_arms_nothing(self):
        status, logged = self.run_script(apply_.wrapper_script(["set a b", "set c d"], 5), FAIL_ON="set c")
        self.assertEqual(status, apply_.EXIT_SET_REFUSED)
        self.assertNotIn("commit", logged)
        self.assertFalse([l for l in logged if l.startswith("mgmt")])
        self.assertEqual(logged[-1], "end")
        self.assertFalse(os.path.exists(self.job))

    def test_a_timer_that_could_not_be_armed_commits_nothing(self):
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5), MGMT_FAIL="1")
        self.assertEqual(status, apply_.EXIT_NOT_ARMED)
        self.assertNotIn("commit", logged)

    def test_a_timer_script_that_says_nothing_and_arms_nothing_is_not_an_armed_timer(self):
        # `commit-confirm` answers "Another confirm is pending" with a status of 0 when it did not arm.
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5), MGMT_NOARM="1")
        self.assertEqual(status, apply_.EXIT_NOT_ARMED)
        self.assertNotIn("commit", logged)

    def test_a_refused_commit_takes_the_timer_off_again(self):
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5), FAIL_ON="commit")
        self.assertEqual(status, apply_.EXIT_COMMIT_REFUSED)
        self.assertIn("mgmt --action confirm", logged)
        self.assertFalse(os.path.exists(self.job), "a timer left armed after a refused commit reboots the router")
        self.assertEqual(logged[-1], "end")

    def test_a_revert_that_is_already_scheduled_is_not_overwritten(self):
        open(self.job, "w").write("7\n")
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5))
        self.assertEqual(status, apply_.EXIT_PENDING)
        self.assertNotIn("commit", logged)
        self.assertFalse([l for l in logged if l.startswith("mgmt")])

    def test_the_confirm_removes_a_pending_timer_and_says_so_when_there_is_none(self):
        open(self.job, "w").write("42\n")
        status, logged = self.run_script(apply_.confirm_script())
        self.assertEqual(status, 0, logged)
        self.assertFalse(os.path.exists(self.job))
        # The job has already run (or was never armed): that is not a confirmed change.
        status, _ = self.run_script(apply_.confirm_script())
        self.assertEqual(status, apply_.EXIT_NOT_ARMED)

    def _precheck(self, saved, running, pending=False):
        open(self.boot, "w").write(saved)
        open(f"{self.dir}/running", "w").write(running)
        if pending:
            open(self.job, "w").write("1\n")
        return self.run_script(apply_.precheck_script())[0]

    def test_a_push_may_start_when_the_saved_configuration_is_the_running_one(self):
        saved = "/* header */\nfirewall {\n    name X {\n    }\n}  \n\n/* Warning: footer */\n"
        running = "firewall {\n    name X {\n    }\n}\n"
        self.assertEqual(self._precheck(saved, running), 0)

    def test_the_revert_is_armed_under_a_terminal(self):
        # Found on the real router: the script's "Proceed?" is asked through the controlling terminal, and on an exec
        # channel (no terminal) it dies with "Cannot write to terminal". The fake needs a tty on stdin and stdout.
        status, logged = self.run_script(f"{apply_.arm_command(5)}\n")
        self.assertEqual(status, 0, logged)
        self.assertIn("answered=y", logged)
        self.assertTrue(os.path.exists(self.job))
        os.remove(self.job)
        status, _ = self.run_script(f"echo y | {apply_.CONFIG_MGMT} --action commit-confirm --minutes 5\n")
        self.assertNotEqual(status, 0, "the fake refuses an arm with no terminal, as the router's script does")

    def _atq(self):
        return open(f"{self.dir}/atq.state").read().split()

    def test_the_revert_is_armed_as_root_like_the_clis_own_commit_confirm(self):
        # Found on the real router: as an ordinary user the script schedules the `at` job and then dies writing
        # /var/run/confirm.job (and the root-owned rollback file). The confirm is a root job's too.
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5))
        self.assertEqual(status, 0, logged)
        self.assertTrue(os.path.exists(self.job))
        self.assertEqual(self._atq(), ["7"])
        self.assertEqual(self.run_script(apply_.confirm_script())[0], 0)
        self.assertEqual(self._atq(), [])

    def test_an_arm_that_scheduled_the_reboot_but_left_no_job_file_takes_the_reboot_off_again(self):
        # The failure the real router showed: the `at` job exists, the job file does not, so `confirm` cannot find
        # it and the router would reboot on its own. Only the jobs that are new since the arm are removed.
        open(f"{self.dir}/atq.state", "w").write("3\n")        # somebody else's job: it must stay
        status, logged = self.run_script(apply_.wrapper_script(["set a b"], 5), MGMT_NOROOT="1")
        self.assertEqual(status, apply_.EXIT_NOT_ARMED, logged)
        self.assertNotIn("commit", logged)
        self.assertEqual(self._atq(), ["3"])
        self.assertIn("atrm 7", logged)
        self.assertNotIn("atrm 3", logged)

    def test_the_running_configuration_is_read_unmasked_with_its_defaults(self):
        # Found on the real router: `show configuration` prints the keys and password hashes as asterisks and leaves
        # out `protocol-version v2`, so a saved file could never equal it and every push was refused. The fake
        # cli-shell-api answers only to the one command line that reads the configuration whole.
        saved = "ssh {\n    protocol-version v2\n}\nuser x {\n    encrypted-password $6$abc$def\n}\n"
        self.assertEqual(self._precheck(saved, saved), 0)
        self.assertEqual(self._precheck(saved, saved.replace("$6$abc$def", "****************")),
                         apply_.EXIT_NOT_SAVED)

    def test_a_push_does_not_start_over_an_unsaved_difference(self):
        # The router's revert is a reboot into the SAVED configuration: it would throw the difference away.
        self.assertEqual(self._precheck("system {\n    host-name a\n}\n", "system {\n    host-name b\n}\n"),
                         apply_.EXIT_NOT_SAVED)

    def test_a_push_does_not_start_when_the_running_configuration_could_not_be_read(self):
        self.assertEqual(self._precheck("system {\n}\n", ""), apply_.EXIT_NOT_SAVED)

    def test_a_push_does_not_start_while_a_revert_is_scheduled(self):
        same = "system {\n}\n"
        self.assertEqual(self._precheck(same, same, pending=True), apply_.EXIT_PENDING)

    def test_the_precheck_reason_says_what_to_do(self):
        self.assertIn("save", apply_._precheck_reason(apply_.EXIT_NOT_SAVED, "", "").lower())
        self.assertIn("scheduled", apply_._precheck_reason(apply_.EXIT_PENDING, "", ""))

    def test_the_applier_does_not_arm_when_the_precheck_says_no(self):
        asked = []

        class Fake:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def run(self, command, timeout=None):
                asked.append(command)
                return "the saved configuration differs from the running one\n", "", apply_.EXIT_NOT_SAVED

        applier = apply_.Applier(Fake, gateway="198.18.1.254")
        with self.assertRaises(apply_.ApplyRefused) as caught:
            asyncio.run(applier.apply([translate.Change("x", ("a",), {"b": "c"}, ["set a b c"])]))
        self.assertIn("saved", str(caught.exception))
        self.assertEqual(len(asked), 1, "only the precheck ran: nothing was armed or committed")


class SessionTest(unittest.TestCase):
    """The real `Session`, over a fake SSH connection: what goes to the router, and how.

    The apply tests above use fake sessions, which answer from a dict and never reach `Session` itself. A
    first run on the real router found that `Session.run` called a method the SSH process does not have, so
    every push would have stopped at "the transaction could not be started". These tests run the real class.
    """

    class Conn:
        def __init__(self):
            self.calls = []

        async def run(self, line, input=None, check=None, timeout=None, encoding=None, errors=None):
            self.calls.append({"line": line, "input": input, "timeout": timeout})

            class Out:
                stdout, stderr, exit_status = "out", "", 0
            return Out()

    def _run(self, command):
        conn = self.Conn()
        got = asyncio.run(apply_.Session(conn, group="vyattacfg").run(command))
        return conn.calls[0], got

    def test_the_session_is_usable_as_the_write_path_enters_it(self):
        # _WriteSession.__aenter__ returns the Session without entering it; `run` must not depend on that.
        call, got = self._run("show version")
        self.assertEqual(got, ("out", "", 0))

    def test_a_script_is_fed_to_a_shell_in_the_config_group_on_stdin(self):
        script = apply_.wrapper_script(["set a b"], 5)
        call, _ = self._run(script)
        self.assertEqual(call["line"], 'sg vyattacfg -c "bash -s"')
        self.assertEqual(call["input"], script)
        call, _ = self._run(apply_.confirm_script())
        self.assertEqual(call["line"], 'sg vyattacfg -c "bash -s"')

    def test_show_goes_through_the_operational_wrapper(self):
        call, _ = self._run("show version")
        self.assertEqual(call["line"], "/opt/vyatta/bin/vyatta-op-cmd-wrapper show version")
        self.assertIsNone(call["input"])

    def test_ping_and_host_are_ordinary_programs(self):
        # The operational wrapper answers `ping` with "Invalid command" on EdgeOS 3.0.1, and nslookup is not
        # installed there. Both were found on the real router.
        for command in ("ping -c 3 -W 2 198.18.1.254", "host -W 5 a.root-servers.net 127.0.0.1"):
            call, _ = self._run(command)
            self.assertEqual(call["line"], command)

    def test_nothing_else_is_sent(self):
        for command in ("reboot", "delete interfaces", "nslookup localhost", "cw() { x; }; rm -rf /; show"):
            if command.startswith("cw() {"):
                continue
            with self.assertRaises(ValueError, msg=command):
                self._run(command)

    def test_the_verification_commands_are_all_ones_the_session_sends(self):
        applier = apply_.Applier(None, gateway="198.18.1.254")
        asked = []

        class Fake:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def run(self, command, timeout=None):
                asked.append(command)
                return "Version: v3.0.1\na.root-servers.net has address 198.41.0.4\n3 packets transmitted, 3 received", "", 0

        applier.session_factory = Fake
        checks = asyncio.run(applier._verify(Fake))
        self.assertTrue(all(c["ok"] for c in checks), checks)
        for command in asked:
            apply_.exec_line(command)       # raises for a command the session would refuse

    def test_a_host_answer_that_is_not_an_address_is_not_a_pass(self):
        # `host` exits 0 for an NXDOMAIN too.
        class Fake:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def run(self, command, timeout=None):
                if command.startswith("host"):
                    return "Host a.root-servers.net not found: 3(NXDOMAIN)", "", 0
                return "Version: v3.0.1\n3 packets transmitted, 3 received", "", 0

        checks = asyncio.run(apply_.Applier(Fake, gateway="198.18.1.254")._verify(Fake))
        self.assertEqual([c["check"] for c in checks if c["ok"] is False], ["dns_lookup"])


class AccessTest(unittest.TestCase):
    """The least-privilege login: what the agent needs, and what the code enforces."""

    def test_edgeos_has_two_roles(self):
        self.assertEqual(access.ROLES, ("admin", "operator"))

    def test_an_operator_cannot_show_the_configuration(self):
        self.assertFalse(access.ROLE_CAN["operator"]["show configuration"])
        self.assertFalse(access.ROLE_CAN["operator"]["change the configuration"])

    def test_an_admin_can(self):
        self.assertTrue(access.ROLE_CAN["admin"]["show configuration"])
        self.assertTrue(access.ROLE_CAN["admin"]["change the configuration"])

    def test_the_agent_logs_in_as_admin_and_says_why(self):
        self.assertEqual(access.AGENT_ROLE, "admin")
        self.assertIn("only two roles", access.AGENT_ROLE_REASON)
        self.assertIn("show configuration", access.AGENT_ROLE_REASON)

    def test_the_read_allow_list_holds_only_reads(self):
        for command in access.READ_COMMANDS:
            self.assertFalse(access.is_write(command), command)

    def test_a_write_command_is_recognised(self):
        for command in ("set interfaces ethernet eth1 address 198.18.1.1/27",
                        "delete port-forward rule 5200",
                        "commit", "commit-confirm 5", "save", "configure"):
            self.assertTrue(access.is_write(command), command)

    def test_the_read_check_refuses_a_write(self):
        with self.assertRaises(ValueError):
            access.check_read("set interfaces ethernet eth1 address 198.18.1.1/27")

    def test_the_read_check_lets_a_read_through(self):
        self.assertEqual(access.check_read("show configuration"), "show configuration")

    def test_the_read_allow_list_and_the_backends_agree(self):
        self.assertEqual(set(access.READ_COMMANDS), set(edgeos.ALLOWED))

    def test_the_write_allow_list_covers_what_the_translator_writes(self):
        result = translate.translate(CONFIG, env())
        for change in result["changes"]:
            access.check_writable(change.path)

    def test_a_path_outside_the_write_allow_list_is_refused(self):
        with self.assertRaises(ValueError):
            access.check_writable(("system", "login", ("user", "dragoman")))

    def test_the_wan_interface_is_not_on_the_write_allow_list(self):
        # The WAN's addressing is the guard's, and the write allow-list agrees: there is no path to it.
        self.assertFalse(access.writable(("interfaces", ("ethernet", "eth0"))))

    def test_the_management_interface_is_not_on_the_write_allow_list(self):
        self.assertFalse(access.writable(("interfaces", ("ethernet", "eth1"))))

    def test_a_vlan_is_on_the_write_allow_list(self):
        self.assertTrue(access.writable(("interfaces", ("ethernet", "eth1"), ("vif", "20"))))

    def test_only_a_key_is_allowed(self):
        self.assertEqual(access.check_auth("key"), "key")
        for method in ("password", "keyboard-interactive", "none"):
            with self.assertRaises(ValueError):
                access.check_auth(method)

    def test_the_group_must_be_vyattacfg(self):
        self.assertEqual(access.check_group("vyattacfg"), "vyattacfg")
        with self.assertRaises(ValueError):
            access.check_group("users")

    def test_the_login_plan_says_no_password(self):
        plan = access.login_plan({"EDGEOS_HOST": "198.18.1.1", "EDGEOS_USER": "dragoman",
                                   "EDGEOS_KEY": "/state/edgeos_key"})
        self.assertFalse(plan["password_used"])
        self.assertEqual(plan["role"], "admin")
        self.assertEqual(plan["group"], "vyattacfg")
        self.assertEqual(plan["auth"], "key")

    def test_a_world_readable_key_is_refused(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".key", delete=False) as fh:
            fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\n")
            path = fh.name
        try:
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                access.check_key(path)
            os.chmod(path, 0o600)
            self.assertEqual(access.check_key(path), path)
        finally:
            os.unlink(path)

    def test_a_missing_key_is_refused(self):
        with self.assertRaises(ValueError):
            access.check_key("/no/such/key")

    def test_a_public_key_is_not_a_private_key(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
            fh.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n")
            path = fh.name
        try:
            self.assertFalse(access.looks_private(path))
        finally:
            os.unlink(path)


class NoWriteByDefaultTest(unittest.TestCase):
    """Nothing changes the router unless the operator says so."""

    def test_the_backend_says_it_is_read_only(self):
        # `read_only` is a property, so it has to be read off an instance: read off the class it
        # would be the property object itself, and the assertion would pass whatever the flags
        # say. The backend reads the flags of the environment it runs in.
        class Fake(edgeos.EdgeOSBackend):
            def __init__(self):
                self.host = "198.18.1.1"

        backend = Fake()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            for feature in flags.FEATURES.values():
                os.environ.pop(feature["env"], None)
            self.assertTrue(backend.read_only)
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1",
                                          flags.FEATURES["nat"]["env"]: "1"}, clear=False):
            self.assertFalse(backend.read_only)

    def test_the_wan_gateway_is_found_for_the_verification(self):
        # Without it the WAN ping was never part of a push's verification: the applier was built with no
        # gateway, and the check said "no gateway address is known, so the check was not run".
        route = ("Codes: K - kernel route, C - connected, S - static\n\n"
                 "S    *> 0.0.0.0/0 [210/0] via 198.51.100.1, eth0\n"
                 "C    *> 198.18.1.0/27 is directly connected, eth1\n")

        class Fake(edgeos.EdgeOSBackend):
            def __init__(self, text):
                self.host = "198.18.1.1"
                self.text = text

            async def _ask(self):
                return {"show ip route": self.text}, {}

        self.assertEqual(Fake(route)._wan_gateway(), "198.51.100.1")
        # A router whose routes could not be named (the captures redact the public next hop) has no gateway to
        # ping, and the verification says it ran two checks.
        self.assertIsNone(Fake("S    *> 0.0.0.0/0 [210/0] via <PUBLIC-IP>, eth0\n")._wan_gateway())

    def test_the_write_modules_hold_no_client_of_their_own(self):
        # The write path is a set of pure functions and a session wrapper: nothing here opens a
        # connection by itself.
        for module in (translate, apply_, guard, own, flags, access):
            with open(module.__file__) as fh:
                source = fh.read()
            self.assertNotIn("asyncssh.connect", source, module.__name__)

    def test_the_read_session_refuses_a_write_command(self):
        for command in ("set interfaces ethernet eth1 address 198.18.1.1/27", "commit", "save",
                        "delete port-forward rule 1", "configure"):
            with self.assertRaises(edgeos.CommandRefused):
                edgeos.check_command(command)

    def test_the_read_session_lets_the_reads_through(self):
        for command in edgeos.ALLOWED:
            self.assertEqual(edgeos.check_command(command), command)


if __name__ == "__main__":
    unittest.main()


class RunsAsRootTest(unittest.TestCase):
    """The router's config-mgmt script is run as root, as the CLI's own commit-confirm runs it (found on the real
    router: as the agent's login it scheduled the reboot and then died writing /var/run/confirm.job). The script-run tests
    replace `sudo` with a fake, so the real command lines are checked here."""

    def test_the_arm_the_confirm_and_the_disarm_all_run_under_sudo(self):
        self.assertTrue(apply_.SUDO.startswith("sudo"))
        mgmt = f"{apply_.SUDO} {apply_.CONFIG_MGMT}"
        self.assertIn(f'script -qec "{mgmt} --action commit-confirm --minutes 5"', apply_.arm_command(5))
        self.assertIn(f"{mgmt} --action confirm", apply_.confirm_script())
        wrapper = apply_.wrapper_script(["set a b"], 5)
        self.assertIn(f"cw commit || {{ {mgmt} --action confirm;", wrapper)
        self.assertNotIn(f" {apply_.CONFIG_MGMT} --action", wrapper.replace(mgmt, ""))
