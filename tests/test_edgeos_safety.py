"""The EdgeOS write path: what the review of #291 found that could open the router or reboot it.

The tests are in the project's style: plain unittest over plain data and a fake session.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: a firewall rule or a port forward that carries a condition the agent cannot write is
    refused as a whole (and so is the rest of that feature), with the real `udapi-net-cfg.json` capture of a UniFi
    OS gateway as the input; a redirect on the LAN is never written as a forward from the WAN; the connection
    states and ports of a rule are written; a rule the agent wrote is not drift; the apply step runs its checks
    before it arms anything, looks a real name up, and is not repeated after the router reverted it.
  * **UNPROVEN-ON-HARDWARE**: that the router accepts `state ... enable` and `source port` as written here, and
    that `a.root-servers.net` is answered by the resolver of every network. No push has run against a router.
"""

import asyncio
import copy
import json
import os
import shlex
import tempfile
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_apply as apply_
import edgeos_cfg as cfg_
import edgeos_config as cfg
import edgeos_own as own
import edgeos_plan as plan_
import edgeos_record as record_
import edgeos_seed as seed
import edgeos_translate as translate
import tests.test_edgeos_write as write_tests

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "controller", "udapi-net-cfg.json")

REAL_APPLIER = apply_.Applier

FIREWALL = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1"}
FORWARDS = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_PORT_FORWARDS": "1"}


def udapi():
    with open(FIXTURE) as fh:
        return json.load(fh)


def parsed(data):
    return cfg_.map_interfaces(cfg_.parse(json.dumps({"udapi": data})))


def rule_set(data, name):
    return next(s for s in data["firewall/filter"] if s["config"]["name"] == name)


def commands(result, needle=""):
    return [c for c in translate.commands_of(result["changes"]) if needle in c]


class FirewallTest(unittest.TestCase):
    """A firewall rule is written with every condition the controller's rule has, or the feature is refused."""

    def test_allow_established_is_written_with_its_states_and_not_as_accept_all(self):
        result = translate.translate(parsed(udapi()), FIREWALL)
        self.assertEqual(result["refused"], [])
        wan_in = commands(result, "firewall name WAN_IN")
        self.assertIn("set firewall name WAN_IN rule 5000 action 'accept'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5000 state established 'enable'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5000 state related 'enable'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5001 state invalid 'enable'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5001 action 'drop'", wan_in)
        # the rule with no condition at all is the controller's "block all other traffic", and it says drop
        self.assertIn("set firewall name WAN_IN rule 5002 action 'drop'", wan_in)
        self.assertFalse([c for c in wan_in if "rule 5002 state" in c])
        # the same for WAN_LOCAL
        self.assertIn("set firewall name WAN_LOCAL rule 5000 state related 'enable'",
                      commands(result, "firewall name WAN_LOCAL"))

    def test_an_accept_rule_never_comes_out_without_the_states_it_has(self):
        result = translate.translate(parsed(udapi()), FIREWALL)
        for change in result["changes"]:
            if change.fields.get("action") == "accept":
                self.assertIn("state", change.fields, change.description)

    def test_ipv6_only_rules_are_reported_and_not_written(self):
        result = translate.translate(parsed(udapi()), FIREWALL)
        skipped = [item["name"] for item in result["skipped"] if item["feature"] == "firewall"]
        self.assertTrue(skipped and all("v6" in name.lower() or "WANv6" in name for name in skipped), skipped)
        self.assertFalse([c for c in translate.commands_of(result["changes"]) if "WANv6" in c])
        self.assertEqual(len(commands(result, "action")), 6)     # three rules in each of the two rule sets

    def test_a_rule_with_a_condition_the_agent_cannot_write_refuses_the_whole_feature(self):
        for key, value in (("source", {"address": "198.18.1.0/27", "sets": ["BLOCKED_HOSTS"]}),
                           ("inInterface", {"id": "eth4"}),
                           ("icmpType", "echo-request"),
                           ("destination", {"address": "198.18.1.6", "mac": "02:00:00:00:00:09"}),
                           ("negateSource", True), ("log", True), ("limit", {"rate": "5/min"})):
            with self.subTest(key=key):
                data = udapi()
                rule_set(data, "WAN_IN")["rules"][0][key] = value
                result = translate.translate(parsed(data), FIREWALL)
                self.assertEqual(result["changes"], [], "one rule is unsupported: no rule may be written")
                self.assertEqual([item["feature"] for item in result["refused"]], ["firewall"])
                self.assertIn(key, result["refused"][0]["reason"])

    def test_the_refusal_names_the_rule_and_the_key(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][1]["source"] = {"sets": ["BLOCKED_HOSTS"]}
        result = translate.translate(parsed(data), FIREWALL)
        self.assertIn("Block Invalid Traffic", result["refused"][0]["reason"])
        self.assertIn("source.sets", result["refused"][0]["reason"])

    def test_a_target_the_agent_does_not_know_is_refused_not_turned_into_accept(self):
        for target in ("LOG", "WAN_LOCAL", "MARK", "NFQUEUE"):
            with self.subTest(target=target):
                data = udapi()
                rule_set(data, "WAN_IN")["rules"][0]["target"] = target
                result = translate.translate(parsed(data), FIREWALL)
                self.assertEqual(result["changes"], [])
                self.assertIn(f"target {target}", result["refused"][0]["reason"])

    def test_a_protocol_the_agent_does_not_write_is_refused_not_turned_into_all(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][0]["protocol"] = "gre"
        result = translate.translate(parsed(data), FIREWALL)
        self.assertEqual(result["changes"], [])
        self.assertIn("gre", result["refused"][0]["reason"])

    def test_ports_and_protocols_are_written(self):
        data = udapi()
        rule = rule_set(data, "WAN_IN")["rules"][0]
        rule.update({"protocol": "tcp", "connectionState": [], "destination": {"port": "8000-8010"},
                     "source": {"address": "198.18.1.0/27", "port": "1024"}})
        result = translate.translate(parsed(data), FIREWALL)
        wan_in = commands(result, "firewall name WAN_IN rule 5000")
        self.assertIn("set firewall name WAN_IN rule 5000 protocol 'tcp'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5000 destination port '8000-8010'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5000 source port '1024'", wan_in)
        self.assertIn("set firewall name WAN_IN rule 5000 source address '198.18.1.0/27'", wan_in)

    def test_a_port_with_a_protocol_that_has_no_ports_is_refused(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][0]["destination"] = {"port": "80"}      # protocol all
        result = translate.translate(parsed(data), FIREWALL)
        self.assertEqual(result["changes"], [])
        self.assertIn("needs tcp, udp or tcp_udp", result["refused"][0]["reason"])

    def test_a_port_that_is_a_command_is_refused(self):
        data = udapi()
        rule = rule_set(data, "WAN_IN")["rules"][0]
        rule.update({"protocol": "tcp", "destination": {"port": "80'; reboot; '"}})
        self.assertEqual(translate.translate(parsed(data), FIREWALL)["changes"], [])

    def test_an_unknown_connection_state_is_refused(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][0]["connectionState"] = ["established", "untracked"]
        result = translate.translate(parsed(data), FIREWALL)
        self.assertEqual(result["changes"], [])
        self.assertIn("untracked", result["refused"][0]["reason"])

    def test_a_rule_that_is_switched_off_is_not_written(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][1]["enabled"] = False
        wan_in = commands(translate.translate(parsed(data), FIREWALL), "firewall name WAN_IN")
        self.assertFalse([c for c in wan_in if "state invalid" in c])

    def test_a_zero_is_a_condition_and_not_nothing(self):
        # `dscp: 0` is "best effort traffic", `icmpType: 0` is an echo reply: written without it, the rule would
        # accept every packet (every ICMP type), and a rule that is refused with 8 must be refused with 0.
        for key in ("dscp", "icmpType", "mark", "tcpFlags"):
            for value in (0, "0"):
                with self.subTest(key=key, value=value):
                    data = udapi()
                    rule_set(data, "WAN_IN")["rules"][0][key] = value
                    result = translate.translate(parsed(data), FIREWALL)
                    self.assertEqual(result["changes"], [])
                    self.assertEqual([item["feature"] for item in result["refused"]], ["firewall"])
                    self.assertIn(key, result["refused"][0]["reason"])

    def test_a_zero_inside_a_condition_is_one_too(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][0]["limit"] = {"burst": 0}
        result = translate.translate(parsed(data), FIREWALL)
        self.assertEqual(result["changes"], [])
        self.assertIn("limit", result["refused"][0]["reason"])

    def test_a_port_forward_with_a_zero_condition_is_refused_too(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), dscp=0))
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual(result["changes"], [])
        self.assertIn("dscp", result["refused"][0]["reason"])

    def test_false_and_empty_values_are_not_conditions(self):
        data = udapi()
        rule = rule_set(data, "WAN_IN")["rules"][2]
        rule.update({"negateInInterface": False, "negateOutInterface": False, "connectionState": [],
                     "source": {"sets": []}, "log": False})
        result = translate.translate(parsed(data), FIREWALL)
        self.assertEqual(result["refused"], [])


class PortForwardTest(unittest.TestCase):
    """A port forward is a hole in the firewall: written as the controller's rule says, or not written."""

    def wan_forward(self, **extra):
        rule = {"chain": "PREROUTING", "description": "Plex", "destination": {"port": "32400"}, "enabled": True,
                "id": 9, "inInterface": {"id": "eth0"}, "ipVersion": "v4only", "log": False, "protocol": "tcp",
                "target": "DNAT", "translation": {"address": "192.0.2.6", "port": "32400"}}
        rule.update(extra)
        return rule

    def test_a_redirect_of_the_lan_is_not_a_forward_from_the_wan(self):
        result = translate.translate(parsed(udapi()), FORWARDS)
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["refused"], [])
        names = [item["name"] for item in result["skipped"] if item["feature"] == "port_forwards"]
        self.assertEqual(names, ["Redirect TCP/UDP traffic to port 53", "Redirect TCP/UDP traffic to port 80"])
        forwards = [item for item in result["skipped"] if item["feature"] == "port_forwards"]
        self.assertIn("br0", forwards[0]["reason"])
        self.assertIn("not on a WAN interface", forwards[0]["reason"])

    def test_a_rule_with_no_interface_is_not_a_forward_from_the_wan_either(self):
        data = udapi()
        rule = self.wan_forward()
        del rule["inInterface"]
        data["firewall/nat"].append(rule)
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual(result["changes"], [])
        plex = next(item for item in result["skipped"] if item["name"] == "Plex")
        self.assertIn("every interface", plex["reason"])

    def test_a_forward_on_the_wan_is_written(self):
        data = udapi()
        data["firewall/nat"].append(self.wan_forward())
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual(result["refused"], [])
        self.assertEqual(commands(result), [
            "set port-forward rule 5200 description 'dragoman: Plex'",
            "set port-forward rule 5200 protocol 'tcp'",
            "set port-forward rule 5200 original-port '32400'",
            "set port-forward rule 5200 forward-to address '192.0.2.6'",
            "set port-forward rule 5200 forward-to port '32400'"])

    def test_a_forward_with_a_limit_on_its_source_is_refused_with_the_other_forwards(self):
        for extra in ({"source": {"address": "203.0.113.0/24"}}, {"source": {"sets": ["TRUSTED"]}},
                      {"destination": {"port": "32400", "address": "203.0.113.9"}},
                      {"inInterface": {"id": "eth0"}, "negateInInterface": True}):
            with self.subTest(extra=extra):
                data = udapi()
                data["firewall/nat"].append(self.wan_forward(description="Open", id=8, destination={"port": "80"},
                                                             translation={"address": "192.0.2.7", "port": "80"}))
                data["firewall/nat"].append(self.wan_forward(**extra))
                result = translate.translate(parsed(data), FORWARDS)
                self.assertEqual(result["changes"], [], "no forward is written when one cannot be")
                self.assertEqual([item["feature"] for item in result["refused"]], ["port_forwards"])
                self.assertIn("Plex", result["refused"][0]["reason"])

    def test_a_protocol_the_agent_does_not_write_is_refused_not_turned_into_tcp_udp(self):
        data = udapi()
        data["firewall/nat"].append(self.wan_forward(protocol="icmp"))
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual(result["changes"], [])
        self.assertIn("icmp", result["refused"][0]["reason"])

    def test_a_port_that_is_a_command_is_refused(self):
        data = udapi()
        data["firewall/nat"].append(self.wan_forward(destination={"port": "80'; reboot; '"}))
        self.assertEqual(translate.translate(parsed(data), FORWARDS)["changes"], [])


def to_configuration(commands_):
    """The commands as the router's `show configuration` writes them: a block per keyword, a name after `name` and
    `rule`, and the last two words of a command a key and its value."""
    tree = {}
    for line in commands_:
        words = shlex.split(line)[1:]
        node = tree
        while words:
            word = words.pop(0)
            if word in ("name", "rule", "route", "interface-route", "next-hop", "next-hop-interface") and words:
                node = node.setdefault(f"{word} {words.pop(0)}", {})
            elif len(words) == 1:
                node[word] = words.pop(0)
            else:
                node = node.setdefault(word, {})

    def render(node, depth=0):
        out = []
        for key, value in node.items():
            if isinstance(value, dict):
                out.append(f"{'    ' * depth}{key} {{")
                out.extend(render(value, depth + 1))
                out.append(f"{'    ' * depth}}}")
            else:
                out.append(f"{'    ' * depth}{key} {json.dumps(value) if ' ' in value else value}")
        return out

    return "\n".join(render(tree)) + "\n"


def record_of(text, directory):
    """The record after a confirmed push of `text`: what the agent has on the router, as the router has it."""
    record = record_.Record(directory)
    objects = [o for o in plan_.router_objects(seed.seed(text))
               if o["kind"] == "static_route" or own.owns(o["number"], o["description"], o["kind"])]
    record.replace(list(plan_.FEATURE), objects)
    return record


ALL_FEATURES = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1", "EDGEOS_FEATURE_PORT_FORWARDS": "1",
                "EDGEOS_FEATURE_NAT": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}


class NoDriftTest(unittest.TestCase):
    """An object the agent wrote is not a difference the next time it pushes the same config."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def written(self, env, data):
        """The router after a push of `data`: its configuration text, and the translator's first result."""
        first = translate.translate(parsed(data), env)
        self.assertEqual(first["refused"], [])
        return to_configuration(translate.commands_of(first["changes"])), first

    def again(self, env, data, text, record=None):
        return translate.translate(parsed(data), env, running=seed.seed(text), record=record)

    def test_an_unchanged_firewall_is_not_sent_and_is_not_drift(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][2].update({"protocol": "tcp", "destination": {"port": "8000-8010"},
                                                     "source": {"address": "198.18.1.0/27", "port": "1024"}})
        text, first = self.written(FIREWALL, data)
        result = self.again(FIREWALL, data, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"]), ([], [], []))
        self.assertEqual(len(result["unchanged"]), len(first["changes"]))

    def test_an_unchanged_port_forward_is_not_sent_and_raises_no_key_error(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        result = self.again(FORWARDS, data, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"]), ([], [], []))
        self.assertEqual(len(result["unchanged"]), 1)

    def test_an_unchanged_firewall_has_no_drift_even_without_a_record(self):
        text, first = self.written(FIREWALL, udapi())
        result = self.again(FIREWALL, udapi(), text)
        self.assertEqual((result["changes"], result["drift"]), ([], []))

    def test_every_object_the_translator_writes_reads_back_as_what_it_asked_for(self):
        # The round trip of the whole write path: the commands, as the router's configuration, read by the seed, in the
        # shape the translator compares with. A field the reader does not give back would show as drift on every push.
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        data["routes/static"] = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 5},
                                 {"destination": "198.19.1.0/24", "interface": "eth1"}]
        text, first = self.written(ALL_FEATURES, data)
        kinds = {plan_.kind_of(c) for c in first["changes"]}
        self.assertEqual(kinds, {"firewall_rule", "nat_rule", "port_forward", "static_route"})
        result = self.again(ALL_FEATURES, data, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"], result["refused"]), ([], [], [], []))
        self.assertEqual(len(result["unchanged"]), len(first["changes"]))

    def test_a_forward_that_was_changed_by_hand_is_drift(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        result = self.again(FORWARDS, data, text.replace("32400", "32401", 1), record)
        self.assertEqual([d["change"] for d in result["drift"]], ["changed"])
        self.assertIn("not what the agent wrote last", result["drift"][0]["why"])

    def test_a_forward_the_controller_changed_is_written_over_and_is_not_drift(self):
        # The case from the review: the target port is changed in UniFi, and the router still has what the agent wrote.
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        data["firewall/nat"][-1]["translation"]["port"] = "32410"
        result = self.again(FORWARDS, data, text, record)
        self.assertEqual(result["drift"], [])
        self.assertEqual(len(result["changes"]), 1)
        commands_ = result["changes"][0].commands
        self.assertEqual(commands_[0], "delete port-forward rule 5200")
        self.assertIn("set port-forward rule 5200 forward-to port '32410'", commands_)
        self.assertEqual(len(result["replaced"]), 1)

    def test_without_a_record_the_same_change_holds_the_push(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        data["firewall/nat"][-1]["translation"]["port"] = "32410"
        result = self.again(FORWARDS, data, text)
        self.assertEqual(len(result["drift"]), 1)
        self.assertIn("no record", result["drift"][0]["why"])

    def test_a_forward_deleted_in_the_controller_is_deleted_on_the_router(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        data["firewall/nat"].pop()
        result = self.again(FORWARDS, data, text, record)
        self.assertEqual(result["changes"], [])
        self.assertEqual([(d["kind"], d["number"]) for d in result["deletes"]], [("port_forward", "5200")])
        self.assertEqual(result["deletes"][0]["path"], ("port-forward", ("rule", "5200")))

    def test_a_forward_deleted_in_the_middle_shifts_the_ones_after_it_and_deletes_the_last(self):
        data = udapi()
        for index, port in enumerate(("80", "443", "8080")):
            data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), id=30 + index, description=f"web {port}",
                                                                    destination={"port": port},
                                                                    translation={"address": "192.0.2.7", "port": port}))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        del data["firewall/nat"][-2]                      # the "443" forward
        result = self.again(FORWARDS, data, text, record)
        self.assertEqual(result["drift"], [])
        self.assertEqual([c.number for c in result["changes"]], ["5201"])
        self.assertEqual([d["number"] for d in result["deletes"]], ["5202"])

    def test_nothing_is_deleted_from_a_feature_that_was_refused(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        data["firewall/nat"][-1]["source"] = {"address": "203.0.113.0/24"}      # a source limit: the feature is refused
        result = self.again(FORWARDS, data, text, record)
        self.assertEqual(result["deletes"], [])
        self.assertEqual([item["feature"] for item in result["refused"]], ["port_forwards"])

    def test_nothing_is_deleted_when_the_controllers_config_has_no_such_section(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        del data["firewall/nat"]
        result = self.again(FORWARDS, data, text, record)
        self.assertEqual(result["deletes"], [])

    def test_a_feature_that_is_off_is_not_deleted_from(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        data["firewall/nat"].pop()
        result = self.again({"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1"}, data, text, record_of(text, self.tmp.name))
        self.assertEqual(result["deletes"], [])

    def test_an_object_the_operator_made_in_the_agents_range_is_never_deleted(self):
        data = udapi()
        text, first = self.written(FORWARDS, data)
        text += "port-forward {\n    rule 5201 {\n        description hand\n        protocol tcp\n        original-port 1\n    }\n}\n"
        result = self.again(FORWARDS, data, text, record_of(text, self.tmp.name))
        self.assertEqual(result["deletes"], [])

    def test_an_object_that_was_changed_by_hand_is_not_deleted_either(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest()))
        text, first = self.written(FORWARDS, data)
        record = record_of(text, self.tmp.name)
        data["firewall/nat"].pop()
        result = self.again(FORWARDS, data, text.replace("32400", "32401", 1), record)
        self.assertEqual(result["deletes"], [])
        self.assertEqual(len(result["drift"]), 1)
        self.assertIn("no longer has it", result["drift"][0]["why"])

    def test_the_same_number_in_two_rule_sets_is_two_objects(self):
        # WAN_IN and WAN_LOCAL both number from 5000: a change by hand in WAN_IN is seen, wherever WAN_LOCAL is listed.
        text, first = self.written(FIREWALL, udapi())
        record = record_of(text, self.tmp.name)
        hand = text.replace("rule 5001 {\n            action drop", "rule 5001 {\n            action accept", 1)
        self.assertNotEqual(hand, text)
        result = self.again(FIREWALL, udapi(), hand, record)
        self.assertEqual([(d["kind"], d["scope"], d["number"]) for d in result["drift"]],
                         [("firewall_rule", "WAN_IN", "5001")])
        # and the same change in WAN_LOCAL is another object
        local = text.replace("name WAN_LOCAL {\n        rule 5000 {\n            action accept",
                             "name WAN_LOCAL {\n        rule 5000 {\n            action drop", 1)
        self.assertNotEqual(local, text)
        result = self.again(FIREWALL, udapi(), local, record)
        self.assertEqual([(d["scope"], d["number"]) for d in result["drift"]], [("WAN_LOCAL", "5000")])

    def test_a_firewall_rule_the_controller_dropped_a_condition_of_is_replaced_whole(self):
        data = udapi()
        rule = next(r for r in rule_set(data, "WAN_IN")["rules"] if r.get("description") == "[WAN_IN]Block All Other Traffic")
        rule.update({"protocol": "tcp", "destination": {"port": "8000-8010"}})
        text, first = self.written(FIREWALL, data)
        record = record_of(text, self.tmp.name)
        rule.update({"protocol": "all", "destination": {}})
        result = self.again(FIREWALL, data, text, record)
        self.assertEqual(result["drift"], [])
        self.assertEqual(len(result["changes"]), 1)
        self.assertEqual(result["changes"][0].commands[0], "delete firewall name WAN_IN rule 5002")
        self.assertFalse([c for c in result["changes"][0].commands if "destination port" in c])


class StaticRouteOwnershipTest(unittest.TestCase):
    """A static route has no tag: the record is what says which routes are the agent's."""

    ROUTES = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 5}]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}

    def data(self, routes):
        data = udapi()
        data["routes/static"] = copy.deepcopy(routes)
        return data

    def router(self, routes):
        first = translate.translate(parsed(self.data(routes)), self.env)
        self.assertEqual(first["refused"], [])
        return to_configuration(translate.commands_of(first["changes"]))

    def again(self, routes, text, record=None):
        return translate.translate(parsed(self.data(routes)), self.env, running=seed.seed(text), record=record)

    def test_a_route_the_router_has_and_the_record_does_not_is_the_routers_own(self):
        text = self.router(self.ROUTES)
        result = self.again(self.ROUTES, text)                  # no record: the agent cannot show it wrote it
        self.assertEqual(result["changes"], [])
        self.assertEqual([(item["feature"], item["kind"]) for item in result["refused"]], [("static_routes", "foreign")])
        self.assertIn("did not write", result["refused"][0]["reason"])
        self.assertEqual(result["deletes"], [])

    def test_a_route_that_is_not_wanted_and_is_not_in_the_record_is_never_deleted(self):
        text = self.router(self.ROUTES)
        result = self.again([], text, record_of(text, self.tmp.name) if False else record_.Record(self.tmp.name))
        self.assertEqual(result["deletes"], [])

    def test_a_route_in_the_record_that_is_unchanged_is_not_sent(self):
        text = self.router(self.ROUTES)
        result = self.again(self.ROUTES, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"], result["refused"]), ([], [], [], []))

    def test_a_route_the_controller_changed_is_replaced(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        result = self.again([{**self.ROUTES[0], "nextHop": "198.18.1.3"}], text, record)
        self.assertEqual(result["drift"], [])
        commands_ = result["changes"][0].commands
        self.assertEqual(commands_[0], "delete protocols static route 198.19.0.0/24")
        self.assertIn("next-hop '198.18.1.3'", commands_[1])

    def test_a_route_the_controller_dropped_is_deleted(self):
        text = self.router(self.ROUTES)
        result = self.again([], text, record_of(text, self.tmp.name))
        self.assertEqual([d["path"] for d in result["deletes"]], [("protocols", "static", ("route", "198.19.0.0/24"))])

    def test_a_route_changed_by_hand_is_drift_and_is_not_deleted(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        result = self.again([], text.replace("198.18.1.2", "198.18.1.9"), record)
        self.assertEqual(result["deletes"], [])
        self.assertEqual(len(result["drift"]), 1)

    def test_the_default_route_is_never_deleted_whatever_the_record_says(self):
        first = translate.translate(parsed(self.data(self.ROUTES)), self.env)
        text = to_configuration(translate.commands_of(first["changes"])
                                + ["set protocols static route 0.0.0.0/0 next-hop 198.18.1.254"])
        record = record_of(text, self.tmp.name)
        self.assertTrue(record.has("static_route", "", "0.0.0.0/0"))
        result = self.again([], text, record)
        self.assertEqual([d["number"] for d in result["deletes"]], ["198.19.0.0/24"])
        self.assertEqual([item["kind"] for item in result["refused"]], ["lock-out"])


class BeforeTheChangeTest(unittest.TestCase):
    """The checks that confirm a push run before anything is armed, and look a real name up."""

    _session = write_tests.ApplyTest._session
    _factory = write_tests.ApplyTest._factory

    GOOD = {
        "show version": ("Version: v3.0.1", "", 0),
        "ping -c 3": ("3 packets transmitted, 3 received, 0% packet loss", "", 0),
        "host -W 5": ("a.root-servers.net has address 198.41.0.4", "", 0),
    }
    CHANGE = [write_tests.ALLOWED]

    def test_a_gateway_that_does_not_answer_means_nothing_is_armed(self):
        asked = []
        answers = {**self.GOOD, "ping -c 3": ("100% packet loss", "", 1)}
        applier = apply_.Applier(self._factory(answers, asked), gateway="198.18.1.254")
        with self.assertRaises(apply_.ApplyRefused) as caught:
            asyncio.run(applier.apply(self.CHANGE))
        self.assertIn("before it", str(caught.exception))
        self.assertIn("198.18.1.254", str(caught.exception))
        self.assertFalse([c for c in asked if "commit-confirm" in c or "port-forward rule 5200" in c], asked)

    def test_a_resolver_that_does_not_answer_means_nothing_is_armed(self):
        asked = []
        answers = {**self.GOOD, "host -W 5": ("Host a.root-servers.net not found: 3(NXDOMAIN)", "", 1)}
        applier = apply_.Applier(self._factory(answers, asked), gateway="198.18.1.254")
        with self.assertRaises(apply_.ApplyRefused) as caught:
            asyncio.run(applier.apply(self.CHANGE))
        self.assertIn("a.root-servers.net", str(caught.exception))
        self.assertFalse([c for c in asked if "commit-confirm" in c], asked)

    def test_the_precheck_comes_first_and_the_checks_run_once_before_the_arm(self):
        asked = []
        applier = apply_.Applier(self._factory(self.GOOD, asked), gateway="198.18.1.254")
        asyncio.run(applier.apply(self.CHANGE))
        arm = next(i for i, c in enumerate(asked) if "commit-confirm" in c)
        before = asked[:arm]
        self.assertEqual(len([c for c in before if c.startswith("ping")]), 1)
        self.assertEqual(len([c for c in before if c.startswith("host")]), 1)
        self.assertEqual(len([c for c in asked[arm:] if c.startswith("host")]), 1)

    def test_the_lookup_is_of_a_name_that_is_not_local(self):
        asked = []
        applier = apply_.Applier(self._factory(self.GOOD, asked), gateway="198.18.1.254")
        asyncio.run(applier.apply(self.CHANGE))
        lookups = [c for c in asked if c.startswith("host")]
        self.assertTrue(lookups)
        self.assertEqual(set(lookups), {"host -W 5 a.root-servers.net 127.0.0.1"})
        self.assertNotIn("localhost", " ".join(lookups))

    def test_the_name_can_be_another_and_is_a_host_name_only(self):
        asked = []
        applier = apply_.Applier(self._factory(self.GOOD, asked), gateway="198.18.1.254", dns_name="example.net")
        asyncio.run(applier.apply(self.CHANGE))
        self.assertIn("host -W 5 example.net 127.0.0.1", asked)
        for bad in ("localhost; reboot", "a b", "", "$(reboot)", "-x", "a" * 300):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                apply_.Applier(None, dns_name=bad)


class PushFixture(unittest.TestCase):
    """A backend with its files in a temporary state directory and an applier that says what it is told to."""

    class Backend(edgeos.EdgeOSBackend):
        _last = 1e18                       # tick() does not read the router

        def __init__(self, state_dir):
            self.host = "198.18.1.1"
            self._state_files(state_dir)
            self.state_dir = state_dir

        def _write_session(self):
            raise AssertionError("no session is opened: the applier is faked")

        def read_config(self):
            with open(os.path.join(os.path.dirname(__file__), "fixtures", "edgeos", "show-configuration.txt")) as fh:
                current = seed.seed(fh.read())
            self._hold_management(current)
            return current

        def _wan_gateway(self):
            return "198.18.1.254"

    ENV = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sent = []

        outcomes = self.outcomes = []

        class Applier:
            def __init__(inner, factory, **kwargs):
                inner.kwargs = kwargs

            async def apply(inner, changes, deletes=(), journal=None):
                commands = [c for change in changes for c in change.commands]
                commands += [apply_.delete_command(path) for path in deletes]
                if journal is not None:
                    journal.begin(commands, 5)
                self.sent.append(commands)
                outcome = outcomes.pop(0)
                if isinstance(outcome, apply_.ApplyRefused) and journal is not None:
                    journal.settle()            # the script said it stopped before the commit
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

        patch = mock.patch.object(edgeos.apply_, "Applier", Applier)
        patch.start()
        self.addCleanup(patch.stop)

    def cfg(self, label="a"):
        """The controller's config, with the description of one firewall rule set to `label`: other labels, other
        commands."""
        data = udapi()
        rule = next(r for r in rule_set(data, "WAN_IN")["rules"] if r.get("description") == "[WAN_IN]Block All Other Traffic")
        rule["description"] = f"[WAN_IN]Block All Other Traffic {label}"
        return json.dumps({"udapi": data})

    def push(self, backend, text):
        with mock.patch.dict(os.environ, self.ENV, clear=False):
            return backend.apply(text)

    CONFIRMED = {"changed": True, "confirmed": True, "saved": False, "checks": [], "commands": [],
                 "reason": "committed and confirmed"}

    def not_confirmed(self):
        return apply_.NotConfirmed("the change was committed but not confirmed: the router did not reach its gateway",
                                   [{"check": "wan_gateway_ping", "ok": False, "detail": "no gateway"}])



class AfterARevertTest(PushFixture):
    """A change the router reverted is not sent again."""

    def test_the_same_commands_are_not_sent_again_after_a_revert(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(len(self.sent), 1)
        for _ in range(3):
            self.assertFalse(self.push(backend, self.cfg()))      # the controller sends it again, and the agent retries
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(backend.last_push["held"])
        self.assertTrue(backend.last_push["reverted"])
        self.assertIn("went back to the configuration it had", backend.last_push["reason"])
        self.assertIn("edgeos-reverted.json", backend.last_push["reason"])

    def test_it_is_remembered_across_a_restart_and_the_file_is_private(self):
        self.outcomes.append(self.not_confirmed())
        self.push(self.Backend(self.tmp.name), self.cfg())
        path = os.path.join(self.tmp.name, "edgeos-reverted.json")
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertFalse(self.push(self.Backend(self.tmp.name), self.cfg()))
        self.assertEqual(len(self.sent), 1)

    def test_a_different_config_is_tried(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([self.not_confirmed(), self.CONFIRMED])
        self.push(backend, self.cfg("a"))
        self.assertTrue(self.push(backend, self.cfg("b")))
        self.assertEqual(len(self.sent), 2)
        self.assertNotEqual(self.sent[0], self.sent[1])

    def test_a_refusal_before_the_commit_is_retried_as_before(self):
        # Nothing was committed, so the router was not reverted and the agent may try again after its pause.
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([apply_.ApplyRefused("the checks do not pass before the push"), self.CONFIRMED])
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertTrue(self.push(backend, self.cfg()))
        self.assertEqual(len(self.sent), 2)

    def test_deleting_the_file_lets_the_push_go_again(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([self.not_confirmed(), self.CONFIRMED])
        self.push(backend, self.cfg())
        os.remove(os.path.join(self.tmp.name, "edgeos-reverted.json"))
        self.assertTrue(self.push(self.Backend(self.tmp.name), self.cfg()))

    def test_a_file_that_is_not_a_list_is_ignored(self):
        for junk in ("not json", "{}", "[1, 2", ""):
            with self.subTest(junk=junk):
                with open(os.path.join(self.tmp.name, "edgeos-reverted.json"), "w") as fh:
                    fh.write(junk)
                self.assertEqual(self.Backend(self.tmp.name)._reverted, [])

    def test_the_dns_name_is_the_setting(self):
        backend = self.Backend(self.tmp.name)
        seen = []
        class Spy(REAL_APPLIER):
            def __init__(inner, factory, **kwargs):
                seen.append(kwargs)
                super().__init__(factory, **kwargs)

            async def apply(inner, changes, deletes=(), journal=None):
                return PushFixture.CONFIRMED

        self.outcomes.append(self.CONFIRMED)
        with mock.patch.object(edgeos.apply_, "Applier", Spy):
            with mock.patch.dict(os.environ, {**self.ENV, "EDGEOS_VERIFY_DNS_NAME": "example.net"}, clear=False):
                backend.apply(self.cfg())
        self.assertEqual(seen[0]["dns_name"], "example.net")
        # a name that is not a host name stops the push before anything is sent
        bad = {**self.ENV, "EDGEOS_VERIFY_DNS_NAME": "x; reboot"}
        with mock.patch.dict(os.environ, bad, clear=False):
            with mock.patch.object(edgeos.apply_, "Applier", REAL_APPLIER):
                self.assertFalse(backend.apply(self.cfg()))
        self.assertIn("host name", backend.last_push["reason"])


CAPTURE = os.path.join(os.path.dirname(__file__), "fixtures", "edgeos", "show-configuration.txt")


def running_config():
    """The router's configuration as the seed reads it: the capture the tests are built on (it has a `vif 20`
    described `Personal`, a DHCP scope for 198.18.2.0/25 in `LAN`, and a NAT rule 5000 the operator made)."""
    with open(CAPTURE) as fh:
        return seed.seed(fh.read())


NETWORKS = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NETWORKS": "1"}
DHCP = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_DHCP": "1"}
NAT = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}


class ExistingObjectsTest(unittest.TestCase):
    """The agent writes the objects it owns, and does not write over the ones that are the router's."""

    def test_a_vif_the_operator_made_is_not_rewritten(self):
        result = translate.translate(write_tests.CONFIG, NETWORKS, running=running_config())
        self.assertEqual(result["changes"], [])
        self.assertEqual([item["feature"] for item in result["refused"]], ["networks"])
        self.assertIn("eth1 vif 20", result["refused"][0]["reason"])
        self.assertIn("Personal", result["refused"][0]["reason"])
        self.assertEqual(result["refused"][0]["kind"], "foreign")

    def test_without_the_check_the_same_config_does_rewrite_it(self):
        # What the review found: with no router configuration to compare with, the vif's description is replaced.
        result = translate.translate(write_tests.CONFIG, NETWORKS)
        self.assertIn("set interfaces ethernet eth1 vif 20 description 'dragoman: Personal'",
                      translate.commands_of(result["changes"]))

    def test_the_agents_own_vif_is_written_again(self):
        running = running_config()
        running["interfaces"]["eth1"]["vlans"][0]["description"] = "dragoman: Personal"
        result = translate.translate(write_tests.CONFIG, NETWORKS, running=running)
        self.assertEqual(result["refused"], [])
        self.assertTrue(translate.commands_of(result["changes"]))

    def test_a_second_scope_for_the_same_subnet_is_not_written_and_neither_are_its_mappings(self):
        result = translate.translate(write_tests.CONFIG, DHCP, running=running_config())
        self.assertEqual(result["changes"], [])
        self.assertEqual([item["feature"] for item in result["refused"]], ["dhcp"])
        self.assertIn("198.18.2.0/25", result["refused"][0]["reason"])
        self.assertIn("'LAN'", result["refused"][0]["reason"])

    def test_another_network_is_still_written_when_one_is_held(self):
        config = copy.deepcopy(write_tests.CONFIG)
        config["networks"].append({"name": "Cameras", "vlan": 90, "ip_subnet": "198.18.9.2/25", "interface": "eth1",
                                   "dhcpd_enabled": True, "dhcpd_start": "198.18.9.10", "dhcpd_stop": "198.18.9.75"})
        result = translate.translate(config, {**NETWORKS, "EDGEOS_FEATURE_DHCP": "1"}, running=running_config())
        self.assertEqual({c.kind for c in result["changes"]}, {"network", "dhcp_scope"})
        self.assertTrue(all("vlan90" in c.path[2][1] or c.number == "90" for c in result["changes"]),
                        [c.number for c in result["changes"]])
        self.assertEqual(len(result["refused"]), 2)

    def test_a_static_mapping_that_is_on_the_router_already_is_not_written_again(self):
        running = running_config()
        mapping = next(m for scope in running["dhcp"] for m in scope["static_mappings"])
        config = copy.deepcopy(write_tests.CONFIG)
        config["networks"] = [{"name": "Cameras", "vlan": 90, "ip_subnet": "198.18.9.2/25", "interface": "eth1",
                               "dhcpd_enabled": True, "dhcpd_start": "198.18.9.10", "dhcpd_stop": "198.18.9.75",
                               "dhcpd_static_mappings": [{"name": "Door", "ip": "198.18.9.20", "mac": mapping["mac"]}]}]
        result = translate.translate(config, DHCP, running=running)
        self.assertEqual([c.kind for c in result["changes"]], ["dhcp_scope"])
        self.assertIn(mapping["mac"], result["refused"][0]["reason"])

    def test_a_firewall_rule_numbered_like_the_agents_that_is_not_its_own_refuses_the_firewall(self):
        running = running_config()
        wan_in = next(r for r in running["firewall"]["rulesets"] if r["name"] == "WAN_IN")
        wan_in["rules"].append({"number": "5001", "description": "mine"})
        result = translate.translate(parsed(udapi()), FIREWALL, running=running)
        self.assertEqual(result["changes"], [], "one rule cannot be written: no rule is")
        self.assertEqual([item["feature"] for item in result["refused"]], ["firewall"])
        self.assertIn("rule 5001 in WAN_IN", result["refused"][0]["reason"])

    def test_the_agents_own_firewall_rules_are_written_again(self):
        running = running_config()
        wan_in = next(r for r in running["firewall"]["rulesets"] if r["name"] == "WAN_IN")
        wan_in["rules"].append({"number": "5001", "description": "dragoman: [WAN_IN]Block Invalid Traffic"})
        result = translate.translate(parsed(udapi()), FIREWALL, running=running)
        self.assertEqual(result["refused"], [])
        self.assertTrue(result["changes"])

    def test_a_port_forward_that_is_not_the_agents_refuses_the_port_forwards(self):
        running = running_config()
        running["port_forwards"]["rules"].append({"number": "5201", "description": "mine"})
        data = udapi()
        for index, port in enumerate(("80", "443")):
            data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), id=20 + index,
                                                                    description=f"web {port}",
                                                                    destination={"port": port},
                                                                    translation={"address": "192.0.2.7", "port": port}))
        result = translate.translate(parsed(data), FORWARDS, running=running)
        self.assertEqual(result["changes"], [])
        self.assertIn("rule 5201", result["refused"][0]["reason"])

    def test_a_nat_rule_that_is_not_the_agents_is_not_written_over(self):
        running = running_config()
        running["nat"].append({"number": "5100", "description": "mine", "type": "masquerade"})
        result = translate.translate(write_tests.CONFIG, NAT, running=running)
        self.assertEqual(result["changes"], [])
        self.assertIn("rule 5100", result["refused"][0]["reason"])

    def test_the_operators_nat_rule_5000_is_not_in_the_way_of_the_agents_5100(self):
        result = translate.translate(write_tests.CONFIG, NAT, running=running_config())
        self.assertEqual(result["refused"], [])
        self.assertIn("set service nat rule 5100 type 'masquerade'", translate.commands_of(result["changes"]))


class UnreadableRouterTest(PushFixture):
    """A push is made against a router whose configuration was read, and not otherwise."""

    ENV = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1"}

    class Unreadable(PushFixture.Backend):
        def read_config(self):
            return None

    class NoManagement(PushFixture.Backend):
        def read_config(self):
            with open(CAPTURE) as fh:
                current = seed.seed(fh.read().replace("address 198.18.1.", "address 198.18.9."))
            current["networks"] = [n for n in current["networks"] if n["name"] != "eth1" or n.get("vlan") is not None]
            self._hold_management(current)
            return current

    def test_a_push_is_not_sent_when_the_configuration_cannot_be_read(self):
        backend = self.Unreadable(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(self.sent, [])
        self.assertTrue(backend.last_push["held"])
        self.assertTrue(backend.last_push["unreadable"])
        self.assertIn("could not be read or parsed", backend.last_push["reason"])

    def test_nor_when_the_management_network_is_not_in_it(self):
        backend = self.NoManagement(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(self.sent, [])
        self.assertIn("management network", backend.last_push["reason"])
        self.assertIn("eth1", backend.last_push["reason"])

    def test_the_dry_run_still_says_what_it_would_do_with_an_unreadable_router(self):
        backend = self.Unreadable(self.tmp.name)
        with mock.patch.dict(os.environ, {"EDGEOS_FEATURE_FIREWALL": "1"}, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            self.assertTrue(backend.apply(self.cfg()))
        self.assertTrue(backend.last_push["dry_run"])
        self.assertIn("could not be read or parsed", backend.last_push["unchecked"])
        self.assertEqual(self.sent, [])

    def test_a_readable_router_is_read_once_to_check_the_push_and_once_to_read_back_what_it_did(self):
        reads = []

        class Counting(PushFixture.Backend):
            def read_config(inner):
                reads.append(True)
                return super().read_config()

        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(Counting(self.tmp.name), self.cfg()))
        self.assertEqual(len(reads), 2)

    def test_what_is_on_the_router_is_what_the_push_is_checked_against(self):
        class Crowded(PushFixture.Backend):
            def read_config(inner):
                current = super().read_config()
                wan_in = next(r for r in current["firewall"]["rulesets"] if r["name"] == "WAN_IN")
                wan_in["rules"].append({"number": "5000", "description": "hand made"})
                return current

        backend = Crowded(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        # nothing was written (the firewall was refused), and a push with a refused part is not a push that worked
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(self.sent, [])
        self.assertIn("rule 5000 in WAN_IN", " ".join(r["reason"] for r in backend.last_push["refused"]))


class SecondWanAndOtherRuleSetsTest(unittest.TestCase):
    """The router has one WAN and two rule sets the agent writes; what the controller has beyond that is listed."""

    def test_a_forward_on_the_second_wan_is_skipped_and_not_written_on_the_first(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), id=21, description="Plex on WAN2",
                                                                inInterface={"id": "eth4"}))
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["refused"], [])
        names = {item["name"]: item["reason"] for item in result["skipped"] if item["feature"] == "port_forwards"}
        self.assertIn("a second WAN", names["Plex on WAN2"])
        self.assertIn("eth4", names["Plex on WAN2"])

    def test_a_forward_on_the_first_wan_is_still_written_next_to_it(self):
        data = udapi()
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), id=21, description="Plex on WAN2",
                                                                inInterface={"id": "eth4"}))
        data["firewall/nat"].append(PortForwardTest.wan_forward(PortForwardTest(), id=22, description="Plex"))
        result = translate.translate(parsed(data), FORWARDS)
        self.assertEqual([c.description for c in result["changes"]], ["dragoman: Plex"])

    def test_the_masquerade_is_the_first_wans_not_the_last(self):
        config = parsed(udapi())
        self.assertEqual(config["nat"], {"masquerade": True, "interface": "eth0"})
        self.assertEqual(config["controller_wan"], "eth0")
        self.assertEqual(config["wans"], ["eth0", "eth4"])
        reasons = [item["reason"] for item in config["skipped"] if item["feature"] == "nat"]
        self.assertTrue(any("a masquerade on eth4, a second WAN" in reason for reason in reasons), reasons)

    def test_a_rule_an_operator_made_in_lan_in_is_listed_as_skipped(self):
        data = udapi()
        rule_set(data, "LAN_IN")["rules"].insert(0, {"id": 60050, "description": "Block the kids' network",
                                                      "target": "DROP", "protocol": "all", "enabled": True,
                                                      "source": {"address": "192.0.2.64/26"}})
        result = translate.translate(parsed(data), FIREWALL)
        skipped = {item["name"]: item["reason"] for item in result["skipped"] if item["feature"] == "firewall"}
        self.assertIn("Block the kids' network", skipped)
        self.assertIn("LAN_IN", skipped["Block the kids' network"])
        self.assertIn("not on the router", skipped["Block the kids' network"])
        self.assertFalse([c for c in translate.commands_of(result["changes"]) if "LAN_IN" in c])

    def test_the_controllers_own_rules_and_chains_are_not_listed(self):
        names = [item["name"] for item in parsed(udapi())["skipped"] if item["feature"] == "firewall"]
        for builtin in ("LAN_IN", "LAN_OUT", "WAN_OUT", "WAN_LOCAL jump", "Allow Network", "reject outgoing"):
            self.assertFalse([name for name in names if builtin in name], (builtin, names))
        # the IPv6-only rules of WAN_IN and WAN_LOCAL are listed by their own reason, as before
        self.assertTrue(all("v6" in name.lower() for name in names), names)

    def test_a_disabled_rule_in_another_rule_set_is_not_listed(self):
        data = udapi()
        rule_set(data, "LAN_IN")["rules"].insert(0, {"id": 60051, "description": "Old rule", "target": "DROP",
                                                      "enabled": False})
        self.assertFalse([i for i in parsed(data)["skipped"] if i["name"] == "Old rule"])


class ParserTest(unittest.TestCase):
    def test_the_parser_keeps_what_the_translator_needs_to_refuse(self):
        data = udapi()
        rule_set(data, "WAN_IN")["rules"][0]["source"] = {"sets": ["X"]}
        firewall = parsed(data)["firewall"]
        self.assertEqual(firewall[3]["unsupported"], ["source.sets"])
        self.assertEqual(firewall[3]["states"], ["established", "related"])
        self.assertEqual(firewall[3]["ip_version"], "v4only")

    def test_the_fixture_is_not_changed_by_the_tests(self):
        self.assertEqual(udapi(), copy.deepcopy(udapi()))


if __name__ == "__main__":
    unittest.main()
