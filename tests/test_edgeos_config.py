"""The EdgeOS configuration parser, the read-only seed and the drift detector.

The fixture is the redacted `show configuration` of an EdgeRouter Lite 3-Port on EdgeOS v3.0.1,
recorded on 2026-12-24 with a read-only command. The client
MAC addresses in the DHCP static mappings are scrubbed: `02:00:00:00:NN:NN`.

What is tested here: the parser of the Vyatta brace format (against the real capture and against
small trees of its own), the seed that imports the router's configuration into the controller's view
without pushing anything, the round trip (a seed built from the capture, read again, is the same),
the drift detector (a change in the configuration is found; a change that was not made is not
reported), and the promise that nothing in this path can write to the router.
"""

import copy
import os
import unittest

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos_config as cfg
import edgeos_drift as drift
import edgeos_seed as seed

HERE = os.path.join(os.path.dirname(__file__), "fixtures", "edgeos")


def text(name):
    with open(os.path.join(HERE, name)) as fh:
        return fh.read()


CONFIG = text("show-configuration.txt")


def mutate(old, new, where=CONFIG):
    """The configuration with one piece of it changed. The change must apply: a test that does
    not change anything would pass for the wrong reason."""
    assert old in where, f"the fixture does not hold {old!r}"
    changed = where.replace(old, new, 1)
    assert changed != where, f"the change of {old!r} did nothing"
    return changed


class Parser(unittest.TestCase):
    """The parser of the Vyatta brace format."""

    def test_the_top_level_sections_of_the_real_capture(self):
        tree = cfg.parse(CONFIG)
        self.assertEqual([c.key for c in tree.children],
                         ["firewall", "interfaces", "port-forward", "service", "system",
                          "traffic-control", "vpn"])

    def test_a_section_is_a_block_with_children(self):
        tree = cfg.parse(CONFIG)
        firewall = tree.child("firewall")
        self.assertIsNotNone(firewall)
        self.assertEqual(firewall.kind, "section")
        # The leaves and the blocks are told apart by their kind.
        self.assertEqual(firewall.child("all-ping").kind, "leaf")
        self.assertEqual(firewall.child("group").kind, "section")

    def test_a_named_block_keeps_its_name(self):
        tree = cfg.parse(CONFIG)
        # `firewall name WAN_IN { ... }` is a block whose name is WAN_IN.
        ruleset = tree.find(("firewall", ("name", "WAN_IN")))
        self.assertIsNotNone(ruleset)
        self.assertEqual(ruleset.name, "WAN_IN")
        self.assertTrue(ruleset.is_list_entry)
        self.assertEqual(ruleset.value_of("default-action"), "drop")
        # `rule 1 { ... }` is a block whose name is 1.
        rule = ruleset.named("rule", "1")
        self.assertEqual(rule.value_of("action"), "accept")
        self.assertEqual(rule.value_of("description"), "allow established sessions")

    def test_a_leaf_keeps_its_value(self):
        tree = cfg.parse(CONFIG)
        eth1 = tree.find(("interfaces", ("ethernet", "eth1")))
        self.assertEqual(eth1.value_of("address"), "198.18.1.1/27")
        self.assertEqual(eth1.value_of("description"), "LAN")
        self.assertEqual(eth1.int_of("mtu"), None)

    def test_a_quoted_value_keeps_its_spaces_and_loses_its_quotes(self):
        tree = cfg.parse(CONFIG)
        ruleset = tree.find(("firewall", ("name", "WAN_IN")))
        self.assertEqual(ruleset.value_of("description"), "packets from Internet to LAN & WLAN")

    def test_a_vif_is_a_block_under_its_interface(self):
        tree = cfg.parse(CONFIG)
        eth1 = tree.find(("interfaces", ("ethernet", "eth1")))
        vifs = eth1.children_of("vif")
        self.assertEqual([v.name for v in vifs], ["20", "30", "40"])
        self.assertEqual(vifs[0].value_of("address"), "198.18.2.2/25")
        self.assertEqual(vifs[0].value_of("description"), "Personal")

    def test_a_block_with_no_name_is_a_section(self):
        tree = cfg.parse(CONFIG)
        group = tree.find(("firewall", "group"))
        self.assertIsNone(group.name)
        self.assertFalse(group.is_list_entry)
        # The address group inside it.
        networks = group.named("network-group", "LAN_NETWORKS")
        self.assertEqual(networks.value_of("description"), "LAN Networks")
        self.assertEqual(networks.value_of("network"), "198.18.0.0/8")

    def test_a_nested_block_is_found_by_its_path(self):
        tree = cfg.parse(CONFIG)
        dhcp = tree.find(("service", "dhcp-server"))
        self.assertIsNotNone(dhcp)
        pool = dhcp.named("shared-network-name", "LAN")
        self.assertEqual(pool.value_of("authoritative"), "disable")
        subnet = pool.named("subnet", "198.18.2.0/25")
        self.assertEqual(subnet.value_of("default-router"), "198.18.2.2")
        # The start address is a block whose name is the address.
        self.assertEqual(subnet.value_of("start"), "198.18.2.10")
        self.assertEqual(subnet.block_of("start").value_of("stop"), "198.18.2.75")

    def test_a_bare_keyword_is_a_leaf_with_no_value(self):
        tree = cfg.parse("interfaces {\n    ethernet eth0 {\n        disable\n    }\n}\n")
        eth0 = tree.find(("interfaces", ("ethernet", "eth0")))
        self.assertIsNone(eth0.value_of("disable"))
        self.assertTrue(eth0.bool_of("disable", False))

    def test_a_boolean_is_read_from_its_value(self):
        tree = cfg.parse("x {\n    a enable\n    b disable\n}\n")
        x = tree.child("x")
        self.assertTrue(x.bool_of("a", False))
        self.assertFalse(x.bool_of("b", True))
        self.assertIsNone(x.bool_of("c", None))

    def test_the_shell_echo_of_the_command_is_dropped(self):
        """The first line of a capture is the command the shell echoed."""
        tree = cfg.parse("$ show configuration\ninterfaces {\n    ethernet eth0 {\n    }\n}\n")
        self.assertEqual([c.key for c in tree.children], ["interfaces"])

    def test_a_brace_inside_a_quoted_value_does_not_open_a_block(self):
        """The braces are read with a scanner that knows the quotes, so a description that holds
        a brace cannot break the tree."""
        tree = cfg.parse('system {\n    domain-name "a { b"\n    host-name edge-router\n}\n')
        system = tree.child("system")
        self.assertEqual(system.value_of("domain-name"), "a { b")
        self.assertEqual(system.value_of("host-name"), "edge-router")
        self.assertEqual(len(system.children), 2)

    def test_an_unclosed_block_is_an_error(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.parse("interfaces {\n    ethernet eth0 {\n    }\n")

    def test_a_closing_brace_with_nothing_open_is_an_error(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.parse("}\n")

    def test_a_line_that_is_not_a_configuration_line_is_an_error(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.parse('system {\n    domain-name "unterminated\n}\n')

    def test_a_comment_is_ignored(self):
        tree = cfg.parse("# a comment\nsystem {\n    host-name edge-router\n}\n")
        self.assertEqual(tree.child("system").value_of("host-name"), "edge-router")

    def test_a_value_with_spaces_and_no_quotes_is_kept_whole(self):
        """`openvpn-option --keepalive 10 120` is one option with two arguments."""
        tree = cfg.parse("interfaces {\n    openvpn vtun0 {\n        openvpn-option --keepalive 10 120\n    }\n}\n")
        vtun = tree.find(("interfaces", ("openvpn", "vtun0")))
        self.assertEqual(vtun.value_of("openvpn-option"), "--keepalive 10 120")

    def test_the_whole_capture_parses_without_an_error(self):
        """Every line of the real capture is a line this parser knows."""
        tree = cfg.parse(CONFIG)
        self.assertTrue(tree.children)


class Seed(unittest.TestCase):
    """The seed: the router's own configuration, imported into the controller's view."""

    def setUp(self):
        self.seed = seed.seed(CONFIG)

    def test_everything_the_seed_carries_is_tagged_as_the_router_s_own(self):
        """Nothing in the seed may look like something the agent made: an imported object says so."""
        def check(obj):
            self.assertIs(obj.get("imported"), True, obj)
            self.assertEqual(obj.get("owned_by"), "router", obj)
            self.assertEqual(obj.get("managed_by"), "router", obj)

        for record in self.seed["interfaces"].values():
            check(record)
        for network in self.seed["networks"]:
            check(network)
        for scope in self.seed["dhcp"]:
            check(scope)
        check(self.seed["dns"])
        check(self.seed["wan"])
        check(self.seed["port_forwards"])
        check(self.seed["firewall"])
        for rule in self.seed["nat"]:
            check(rule)
        for route in self.seed["static_routes"]:
            check(route)

    def test_the_seed_says_that_nothing_was_pushed(self):
        self.assertTrue(self.seed["read_only"])
        self.assertFalse(self.seed["pushed"])

    def test_the_networks_are_the_interfaces_and_the_vlans(self):
        got = [(n["name"], n["vlan"], n["addresses"], n["description"]) for n in self.seed["networks"]]
        self.assertEqual(got, [
            ("eth1", None, ["198.18.1.1/27"], "LAN"),
            ("eth1.20", 20, ["198.18.2.2/25"], "Personal"),
            ("eth1.30", 30, ["198.18.3.2/25"], "Private/IoT"),
            ("eth1.40", 40, ["198.18.4.2/24"], "Testing"),
            ("eth2", None, ["192.168.2.1/24"], "LAN2"),
        ])

    def test_the_vlan_interfaces_say_which_interface_they_sit_on(self):
        by_name = {n["name"]: n for n in self.seed["networks"]}
        self.assertEqual(by_name["eth1.20"]["parent"], "eth1")
        self.assertEqual(by_name["eth1.40"]["parent"], "eth1")

    def test_the_wan_is_a_dhcp_client(self):
        wan = self.seed["wan"]
        self.assertEqual(wan["interface"], "eth0")
        self.assertEqual(wan["mode"], "dhcp")
        self.assertEqual(wan["description"], "WAN")

    def test_the_dhcp_scopes_and_their_address_ranges(self):
        got = {s["pool"]: s for s in self.seed["dhcp"]}
        self.assertEqual(sorted(got), ["GuestLAN", "LAN"])
        lan = got["LAN"]
        self.assertEqual(lan["subnet"], "198.18.2.0/25")
        self.assertEqual(lan["default_router"], "198.18.2.2")
        self.assertEqual(lan["dns_servers"], ["198.18.1.6"])
        self.assertEqual(lan["domain_name"], "example.home")
        self.assertEqual(lan["lease"], 86400)
        self.assertEqual(lan["range"], {"start": "198.18.2.10", "stop": "198.18.2.75"})
        self.assertEqual(lan["unifi_controller"], "198.18.1.6")
        guest = got["GuestLAN"]
        self.assertEqual(guest["range"], {"start": "198.18.3.10", "stop": "198.18.3.88"})
        self.assertIsNone(guest["domain_name"])

    def test_the_static_mappings_come_with_their_addresses_and_macs(self):
        lan = [s for s in self.seed["dhcp"] if s["pool"] == "LAN"][0]
        mappings = {m["name"]: m for m in lan["static_mappings"]}
        self.assertEqual(len(mappings), 28)
        self.assertEqual(mappings["Printer1"]["ip"], "198.18.2.38")
        self.assertRegex(mappings["Printer1"]["mac"], r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
        # The guest scope has three of its own.
        guest = [s for s in self.seed["dhcp"] if s["pool"] == "GuestLAN"][0]
        self.assertEqual(len(guest["static_mappings"]), 3)

    def test_the_dns_forwarders_are_the_interfaces_the_resolver_listens_on(self):
        self.assertEqual(self.seed["dns"]["listen_on"], ["eth1", "eth2", "vtun0"])
        self.assertEqual(self.seed["dns"]["cache_size"], 150)
        # The router's own resolver is a separate thing: it is the name server of the system.
        self.assertEqual(self.seed["name_servers"], ["198.18.1.6"])

    def test_the_nat_rule_is_the_masquerade_for_the_wan(self):
        self.assertEqual(len(self.seed["nat"]), 1)
        rule = self.seed["nat"][0]
        self.assertEqual(rule["number"], "5000")
        self.assertEqual(rule["type"], "masquerade")
        self.assertEqual(rule["outbound_interface"], "eth0")

    def test_the_port_forwards_are_the_two_the_router_runs(self):
        pf = self.seed["port_forwards"]
        self.assertEqual(pf["wan_interface"], "eth0")
        self.assertEqual(pf["lan_interfaces"], ["eth1.20", "eth1"])
        self.assertTrue(pf["hairpin_nat"])
        rules = {r["description"]: r for r in pf["rules"]}
        self.assertEqual(sorted(rules), ["Plex", "WG-VPN"])
        self.assertEqual(rules["Plex"]["original_port"], "32400")
        self.assertEqual(rules["Plex"]["address"], "198.18.1.6")
        self.assertEqual(rules["Plex"]["port"], "32400")
        self.assertEqual(rules["Plex"]["protocol"], "tcp_udp")

    def test_the_firewall_is_imported_as_read_only_information(self):
        fw = self.seed["firewall"]
        rulesets = {r["name"]: r for r in fw["rulesets"]}
        self.assertEqual(sorted(rulesets), ["WAN_IN", "WAN_LOCAL"])
        self.assertEqual(rulesets["WAN_IN"]["default_action"], "drop")
        self.assertEqual(rulesets["WAN_IN"]["description"], "packets from Internet to LAN & WLAN")
        self.assertEqual(len(rulesets["WAN_IN"]["rules"]), 2)
        self.assertEqual(rulesets["WAN_IN"]["rules"][0]["action"], "accept")
        self.assertEqual(rulesets["WAN_IN"]["rules"][0]["states"]["established"], True)
        self.assertEqual(rulesets["WAN_IN"]["rules"][0]["states"]["new"], False)
        # The address group the rulesets use.
        self.assertEqual(fw["groups"], [{"group": "LAN_NETWORKS", "description": "LAN Networks",
                                         "networks": ["198.18.0.0/8"]}])

    def test_the_system_settings_come_from_the_configuration(self):
        system = self.seed["system"]
        self.assertEqual(system["host_name"], "edge-router")
        self.assertEqual(system["domain_name"], "example.home")
        self.assertEqual(system["time_zone"], "America/New_York")
        self.assertEqual(system["static_host_mappings"],
                         [{"host_name": "dns-host", "alias": "dns-host", "inet": "198.18.1.6"}])
        self.assertEqual(len(system["ntp_servers"]), 4)

    def test_the_interfaces_carry_their_vlans(self):
        eth1 = self.seed["interfaces"]["eth1"]
        self.assertEqual(eth1["type"], "ethernet")
        self.assertEqual([v["vlan"] for v in eth1["vlans"]], [20, 30, 40])
        # The VLAN 40 interface has an IPv4 address and asks for one over IPv6 as well.
        self.assertEqual(eth1["vlans"][2]["addresses"], ["198.18.4.2/24", "dhcpv6"])
        # The network of VLAN 40 is the IPv4 address alone.
        by_name = {n["name"]: n for n in self.seed["networks"]}
        self.assertEqual(by_name["eth1.40"]["addresses"], ["198.18.4.2/24"])
        # eth2 is disabled in the configuration, and the seed says so.
        self.assertTrue(self.seed["interfaces"]["eth2"]["disabled"])
        self.assertFalse(self.seed["interfaces"]["eth1"]["disabled"])

    def test_the_seed_of_the_real_capture_is_the_same_every_time(self):
        """The round trip: the same configuration gives the same seed."""
        self.assertEqual(seed.seed(CONFIG), self.seed)

    def test_a_seed_survives_json(self):
        """The seed is plain data: it goes into the controller's record as JSON."""
        import json
        again = json.loads(json.dumps(self.seed))
        self.assertEqual(again, self.seed)


class Drift(unittest.TestCase):
    """The drift detector: the running configuration against the seed."""

    def setUp(self):
        self.seed = seed.seed(CONFIG)
        self.running = seed.seed(CONFIG)

    def test_the_same_configuration_has_no_drift(self):
        report = drift.report(self.running, self.seed)
        self.assertTrue(report["in_sync"])
        self.assertEqual(report["count"], 0)
        self.assertEqual(report["differences"], [])
        self.assertIn("no drift", report["summary"])

    def test_the_report_says_that_it_changes_nothing(self):
        report = drift.report(self.running, self.seed)
        self.assertTrue(report["read_only"])
        self.assertFalse(report["repaired"])

    def test_a_changed_address_is_found(self):
        changed = mutate("address 198.18.1.1/27", "address 198.18.1.9/27")
        report = drift.report(seed.seed(changed), self.seed)
        self.assertFalse(report["in_sync"])
        # The address is in the interface eth1 and in the network eth1: both are reported.
        objects = {d["object"] for d in report["differences"]}
        self.assertIn("network", objects)
        self.assertIn("interface", objects)
        difference = [d for d in report["differences"]
                      if d["object"] == "network" and d["key"] == "eth1"][0]
        self.assertEqual(difference["kind"], "changed")
        self.assertEqual(difference["field"], "addresses")
        self.assertEqual(difference["have"], ["198.18.1.9/27"])
        self.assertEqual(difference["want"], ["198.18.1.1/27"])

    def test_a_removed_vlan_is_found(self):
        """A VLAN taken off the router by hand is a difference the operator must see."""
        changed = mutate("""        vif 40 {
            address 198.18.4.2/24
            address dhcpv6
            description Testing
        }
""", "")
        report = drift.report(seed.seed(changed), self.seed)
        self.assertFalse(report["in_sync"])
        kinds = {(d["object"], d["key"], d["kind"]) for d in report["differences"]}
        self.assertIn(("network", "eth1.40", "missing"), kinds)

    def test_a_new_static_mapping_is_found(self):
        changed = mutate("""                static-mapping Printer1 {
                    ip-address 198.18.2.38
                    mac-address 02:00:00:00:01:04
                }
""", """                static-mapping Printer1 {
                    ip-address 198.18.2.38
                    mac-address 02:00:00:00:01:04
                }
                static-mapping NewThing {
                    ip-address 198.18.2.99
                    mac-address aa:bb:cc:dd:ee:ff
                }
""")
        report = drift.report(seed.seed(changed), self.seed)
        kinds = {(d["object"], d["key"]) for d in report["differences"]}
        self.assertIn(("dhcp_mapping", "NewThing"), kinds)

    def test_a_changed_port_forward_is_found(self):
        changed = mutate("""        forward-to {
            address 198.18.1.6
            port 32400
        }""", """        forward-to {
            address 198.18.1.7
            port 32400
        }""")
        report = drift.report(seed.seed(changed), self.seed)
        differences = [d for d in report["differences"] if d["object"] == "port_forward"]
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["field"], "address")
        self.assertEqual(differences[0]["have"], "198.18.1.7")
        self.assertEqual(differences[0]["want"], "198.18.1.6")

    def test_a_changed_firewall_rule_is_found(self):
        changed = mutate("""        rule 1 {
            action accept
            description "allow established sessions\"""", """        rule 1 {
            action drop
            description "allow established sessions\"""")
        report = drift.report(seed.seed(changed), self.seed)
        differences = [d for d in report["differences"] if d["object"] == "firewall_rule"]
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["field"], "action")
        self.assertEqual(differences[0]["have"], "drop")
        self.assertEqual(differences[0]["want"], "accept")

    def test_a_removed_dns_forwarder_is_found(self):
        changed = mutate("            listen-on eth2\n", "")
        report = drift.report(seed.seed(changed), self.seed)
        differences = [d for d in report["differences"] if d["object"] == "dns"]
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["field"], "listen_on")

    def test_a_changed_nat_rule_is_found(self):
        changed = mutate("            outbound-interface eth0\n", "            outbound-interface eth2\n")
        report = drift.report(seed.seed(changed), self.seed)
        differences = [d for d in report["differences"] if d["object"] == "nat_rule"]
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["have"], "eth2")
        self.assertEqual(differences[0]["want"], "eth0")

    def test_the_drift_of_a_mutated_copy_does_not_touch_the_original(self):
        """The seed the operator keeps is not changed by the comparison."""
        before = copy.deepcopy(self.seed)
        changed = mutate("description LAN", "description LAN-renamed")
        drift.report(seed.seed(changed), self.seed)
        self.assertEqual(self.seed, before)

    def test_the_summary_counts_the_kinds(self):
        changed = mutate("address 198.18.1.1/27", "address 198.18.1.9/27")
        report = drift.report(seed.seed(changed), self.seed)
        self.assertIn("changed", report["summary"])
        self.assertIn("drift", report["summary"])


class Scrub(unittest.TestCase):
    """The secrets in the configuration text, replaced before anything else sees them."""

    def test_a_password_is_replaced_by_a_marker(self):
        scrubbed = cfg.scrub("        encrypted-password hunter2\n")
        self.assertEqual(scrubbed, "        encrypted-password <REDACTED>\n")
        self.assertNotIn("hunter2", scrubbed)

    def test_the_ssh_key_of_a_user_is_replaced(self):
        scrubbed = cfg.scrub("                    key ssh-ed25519 AAAA\n")
        self.assertNotIn("AAAA", scrubbed)
        self.assertIn("key <REDACTED>", scrubbed)

    def test_the_snmp_community_is_replaced_and_its_brace_is_kept(self):
        """The community opens a block: `community <secret> {`. The brace must survive, or the
        configuration would not parse any more."""
        scrubbed = cfg.scrub("        community <secret> {\n            authorization ro\n        }\n")
        self.assertIn("community <REDACTED> {", scrubbed)
        self.assertNotIn("<secret>", scrubbed)
        # And the whole thing still parses.
        cfg.parse(scrubbed)

    def test_the_shape_of_the_configuration_is_kept(self):
        """Only the value is replaced: the keyword stays, so the parser still sees the users."""
        scrubbed = cfg.scrub("        user dragoman {\n            level admin\n        }\n")
        self.assertIn("user dragoman {", scrubbed)

    def test_a_keyword_that_is_only_a_prefix_of_another_is_left_alone(self):
        """`key-file` is a file name, not a key: it must not be redacted."""
        scrubbed = cfg.scrub("            key-file /config/auth/vpn/host-decrypted.key\n")
        self.assertIn("key-file /config/auth/vpn/host-decrypted.key", scrubbed)

    def test_the_scrubbed_capture_still_parses(self):
        cfg.parse(cfg.scrub(CONFIG))

    def test_the_seed_carries_no_secret_of_the_real_capture(self):
        """The seed of the real capture holds no password, no community and no key."""
        import json
        blob = json.dumps(seed.seed(CONFIG))
        for word in ("encrypted-password", "plaintext-password", "ssh-ed25519",
                     "<REDACTED>", "hunter2"):
            self.assertNotIn(word, blob)

    def test_a_malformed_line_is_not_quoted_in_the_error(self):
        """The parser's error names the line, not its text.

        `show configuration` holds the router's passwords. A malformed line may hold one, and an
        exception message ends up in the log, so the text of the line must not be in the message.
        The line here is a value whose quote is never closed, which is not a line this parser knows.
        """
        with self.assertRaises(cfg.ConfigError) as caught:
            cfg.parse('encrypted-password "hunter2\n')
        self.assertNotIn("hunter2", str(caught.exception))
        self.assertIn("line 1", str(caught.exception))

    def test_the_raw_configuration_text_never_reaches_a_log(self):
        """None of the modules that see the configuration text writes to a log.

        The text is in the agent's memory between the read and the parse. The modules that read it
        do not log at all, so the text cannot reach a log line from them; and the backend logs the
        exception of a failed read, which is why the parser's message must not hold the text.
        """
        import ast
        for module in ("edgeos_config", "edgeos_seed", "edgeos_drift", "edgeos_live"):
            path = os.path.join(tests.util.ROOT, "agent", f"{module}.py")
            with open(path) as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = getattr(func, "id", None) or getattr(func, "attr", None) or ""
                    self.assertNotIn(name, ("log", "logger", "logging", "print"),
                                     f"{module} calls {name}")


class ReadOnly(unittest.TestCase):
    """The promise that this path cannot write to the router."""

    def test_the_seed_module_holds_no_command_that_would_change_the_router(self):
        """The seed and the drift detector read a text; they send nothing.

        This is checked in the source, not only by the behaviour: the modules do not import a
        client at all, and the code (the lines that are not comments and not inside a string) names
        no write.
        """
        import ast
        for module in ("edgeos_config", "edgeos_seed", "edgeos_drift"):
            path = os.path.join(tests.util.ROOT, "agent", f"{module}.py")
            with open(path) as fh:
                source = fh.read()
            tree = ast.parse(source)
            # No import that could reach the router or the shell.
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [a.name for a in getattr(node, "names", [])]
                    module_name = getattr(node, "module", None) or ""
                    for name in names + ([module_name] if module_name else []):
                        self.assertNotIn(name, ("asyncssh", "subprocess", "socket", "os.system",
                                                "paramiko", "telnetlib"), f"{module}: {name}")
            # No string in the code that names a write. The docstrings are left out: they say in
            # words that nothing is written, and the words there are not commands.
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value.strip() in ("commit", "configure", "load", "save"):
                        self.fail(f"{module}: the module holds the word {node.value!r}")
            # And no call that could send anything.
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = getattr(func, "id", None) or getattr(func, "attr", None) or ""
                    self.assertNotIn(name, ("system", "popen", "run", "check_output", "Popen",
                                            "call", "check_call", "execv", "spawn"), f"{module}: {name}")

    def test_the_backend_cannot_send_a_write_command(self):
        """The backend's own allow-list still refuses every write."""
        import edgeos
        for command in ("commit", "configure", "set system host-name x", "delete system host-name",
                        "load", "save"):
            with self.subTest(command=command):
                with self.assertRaises(edgeos.CommandRefused):
                    edgeos.check_command(command)

    def test_the_seed_carries_no_command_to_run(self):
        """The seed is data: it holds no command for the operator to run either."""
        text = repr(seed.seed(CONFIG))
        for word in ("commit", "configure", "set ", "delete "):
            self.assertNotIn(f"'{word}", text)
            self.assertNotIn(f'"{word}', text)


if __name__ == "__main__":
    unittest.main()
