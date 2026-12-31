"""The EdgeOS write path's memory: what it wrote, what it sent and has not heard the end of, and what it was given while
it was off. And the choke point that sends: the write allow-list, and a push whose answer was lost.

The tests are in the project's style: plain unittest over plain data and a fake session; the backend is the real class
with its SSH and its applier faked, and the state directory is a real temporary directory.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: a push that is sent is written down first, and stays written down when the connection is lost,
    so the same commands are not sent again (the review sent them three times); an object the controller dropped is
    deleted and one it changed is replaced, by what the agent last wrote; the write allow-list is enforced on the
    commands that are sent; a config given while the write path was off is applied when it is turned on.
  * **UNPROVEN-ON-HARDWARE**: the `delete` commands on a real router, and how the router behaves when the connection is
    lost during a commit (the lab router was never made to lose one).
"""

import asyncio
import copy
import json
import os
import stat
import tempfile
import time
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import edgeos
import edgeos_access as access
import edgeos_apply as apply_
import edgeos_own as own
import edgeos_plan as plan_
import edgeos_record as record_
from edgeos_seed import seed as seed_
import edgeos_translate as translate
import tests.test_edgeos_safety as safety
import tests.test_edgeos_write as write_tests

FORWARD_ENV = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_PORT_FORWARDS": "1"}


def private(path):
    return oct(stat.S_IMODE(os.stat(path).st_mode))


class RecordFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def entry(self, kind="port_forward", scope="", number="5200", **fields):
        return {"kind": kind, "scope": scope, "number": number, "description": "dragoman: x",
                "fields": fields or {"protocol": "tcp"}}

    def test_a_record_is_kept_between_runs_and_is_private(self):
        record = record_.Record(self.dir)
        self.assertFalse(record.known)
        self.assertTrue(record.replace(list(plan_.FEATURE), [self.entry()]))
        again = record_.Record(self.dir)
        self.assertTrue(again.known)
        self.assertEqual(again.get("port_forward", "", "5200"), {"protocol": "tcp"})
        self.assertEqual(private(os.path.join(self.dir, "edgeos-written.json")), "0o600")

    def test_replacing_some_kinds_keeps_the_others(self):
        record = record_.Record(self.dir)
        record.replace(["port_forward", "firewall_rule"], [self.entry(), self.entry("firewall_rule", "WAN_IN", "5000")])
        record.replace(["port_forward"], [])
        self.assertFalse(record.has("port_forward", "", "5200"))
        self.assertTrue(record.has("firewall_rule", "WAN_IN", "5000"))

    def test_a_file_that_cannot_be_read_is_no_record_at_all(self):
        path = os.path.join(self.dir, "edgeos-written.json")
        for junk in ("not json", "[]", "{}", '{"objects": []}', ""):
            with self.subTest(junk=junk):
                with open(path, "w") as fh:
                    fh.write(junk)
                record = record_.Record(self.dir)
                self.assertFalse(record.known)
                self.assertEqual(record.objects, {})

    def test_a_record_that_cannot_be_saved_is_not_kept_in_memory_either(self):
        record = record_.Record(os.path.join(self.dir, "missing"))
        self.assertFalse(record.replace(list(plan_.FEATURE), [self.entry()]))
        self.assertFalse(record.known)
        self.assertFalse(record.has("port_forward", "", "5200"))

    def test_the_same_number_in_two_rule_sets_is_two_keys(self):
        record = record_.Record(self.dir)
        record.replace(["firewall_rule"], [self.entry("firewall_rule", "WAN_IN", "5000", action="accept"),
                                           self.entry("firewall_rule", "WAN_LOCAL", "5000", action="drop")])
        self.assertEqual(record.get("firewall_rule", "WAN_IN", "5000"), {"action": "accept"})
        self.assertEqual(record.get("firewall_rule", "WAN_LOCAL", "5000"), {"action": "drop"})

    def test_a_pending_push_is_written_before_it_is_sent_and_is_private(self):
        pending = record_.Pending(self.dir)
        self.assertTrue(pending.begin(["set a", "set b"], 5, now=1000))
        path = os.path.join(self.dir, "edgeos-pending.json")
        self.assertEqual(private(path), "0o600")
        data = json.load(open(path))
        self.assertEqual(data["digest"], record_.digest(["set a", "set b"]))
        self.assertNotIn("set a", open(path).read(), "the commands themselves are not kept, only their digest")
        self.assertEqual(record_.Pending(self.dir).item["sent"], 1000)         # a restart finds it

    def test_a_push_that_cannot_be_written_down_is_not_sent(self):
        self.assertFalse(record_.Pending(os.path.join(self.dir, "missing")).begin(["set a"], 5))

    def test_settling_forgets_the_push(self):
        pending = record_.Pending(self.dir)
        pending.begin(["set a"], 5)
        pending.settle()
        self.assertIsNone(pending.item)
        self.assertIsNone(record_.Pending(self.dir).item)
        pending.settle()                                                        # and again: no error

    def test_the_wait_is_the_revert_window_and_a_margin(self):
        pending = record_.Pending(self.dir)
        self.assertIsNone(pending.waiting())
        pending.begin(["set a"], 5, now=1000)
        self.assertEqual(pending.waiting(now=1000), 5 * 60 + record_.Pending.MARGIN)
        self.assertEqual(pending.waiting(now=1000 + 5 * 60 + record_.Pending.MARGIN + 1), 0)

    def test_the_config_given_while_the_write_path_was_off_is_kept_privately(self):
        unapplied = record_.Unapplied(self.dir)
        self.assertIsNone(unapplied.take())
        unapplied.keep("{}")
        self.assertEqual(unapplied.take(), "{}")
        self.assertEqual(private(os.path.join(self.dir, "edgeos-unapplied.json")), "0o600")
        unapplied.clear()
        self.assertIsNone(record_.Unapplied(self.dir).take())


class FakeSession:
    """The session of the write path: scripted answers, and a record of what was asked."""

    def __init__(self, script_answer=(0, "", ""), fail_on_script=None, confirm_fail=None):
        self.script_answer = script_answer
        self.fail_on_script = fail_on_script
        self.confirm_fail = confirm_fail
        self.ran = []

    def factory(self):
        outer = self

        class Cm:
            async def __aenter__(inner):
                return inner

            async def __aexit__(inner, *exc):
                return False

            async def run(inner, command, timeout=60):
                outer.ran.append(command)
                if command.startswith("cw() {"):
                    if "echo ok" in command:                                    # the precheck
                        return "ok\n", "", 0
                    if "cw begin" not in command:                               # the confirm
                        if outer.confirm_fail:
                            raise outer.confirm_fail
                        return "", "", 0
                    if outer.fail_on_script:
                        raise outer.fail_on_script
                    status, out, err = outer.script_answer
                    return out, err, status
                if command.startswith("show version"):
                    return "Version: x\n", "", 0
                if command.startswith("ping"):
                    return "3 packets transmitted, 3 received, 0% packet loss\n", "", 0
                return "a.root-servers.net has address 198.41.0.4\n", "", 0

        return Cm()


class Journal:
    def __init__(self, ok=True):
        self.ok, self.begun, self.settled = ok, [], 0

    def begin(self, commands, minutes):
        self.begun.append((list(commands), minutes))
        return self.ok

    def settle(self):
        self.settled += 1


class ApplierJournalTest(unittest.TestCase):
    """The apply step writes the push down before it is sent, and says when the answer was lost."""

    def applier(self, session):
        return apply_.Applier(session.factory, tries=1, wait=0, gateway="198.18.1.254")

    def run_apply(self, session, journal, changes=None):
        return asyncio.run(self.applier(session).apply(changes or [write_tests.ALLOWED], journal=journal))

    def test_the_push_is_written_down_before_the_script_is_sent(self):
        session, journal = FakeSession(), Journal()
        order = []
        real_begin = journal.begin
        journal.begin = lambda *a: order.append(("begin", len(session.ran))) or real_begin(*a)
        self.run_apply(session, journal)
        self.assertEqual(len(journal.begun), 1)
        script_index = next(i for i, c in enumerate(session.ran) if "cw begin" in c)
        self.assertLess(order[0][1], script_index + 1)
        self.assertEqual(order[0][1], script_index, "begin() was called right before the script, after the checks")

    def test_a_push_that_cannot_be_written_down_is_not_sent(self):
        session = FakeSession()
        with self.assertRaises(apply_.ApplyRefused) as caught:
            self.run_apply(session, Journal(ok=False))
        self.assertIn("written down", str(caught.exception))
        self.assertFalse([c for c in session.ran if "cw begin" in c])

    def test_a_connection_lost_while_the_script_runs_is_an_unknown_outcome_and_stays_written_down(self):
        for failure in (TimeoutError("no answer"), ConnectionResetError("reset"), OSError("gone")):
            with self.subTest(failure=type(failure).__name__):
                session, journal = FakeSession(fail_on_script=failure), Journal()
                with self.assertRaises(apply_.OutcomeUnknown) as caught:
                    self.run_apply(session, journal)
                self.assertIn("may have committed", str(caught.exception))
                self.assertEqual(journal.settled, 0, "the push is still out there")

    def test_a_status_the_script_does_not_give_is_an_unknown_outcome(self):
        for status in (255, 1, 137, None):
            with self.subTest(status=status):
                session, journal = FakeSession(script_answer=(status, "", "")), Journal()
                with self.assertRaises(apply_.OutcomeUnknown):
                    self.run_apply(session, journal)
                self.assertEqual(journal.settled, 0)

    def test_a_status_the_script_gives_means_nothing_was_committed_and_the_push_is_forgotten(self):
        for status in (apply_.EXIT_SET_REFUSED, apply_.EXIT_NOT_ARMED, apply_.EXIT_COMMIT_REFUSED, apply_.EXIT_PENDING):
            with self.subTest(status=status):
                session, journal = FakeSession(script_answer=(status, "", "refused")), Journal()
                with self.assertRaises(apply_.ApplyRefused):
                    self.run_apply(session, journal)
                self.assertEqual(journal.settled, 1)

    def test_a_login_that_does_not_open_means_nothing_was_sent_and_the_push_is_forgotten(self):
        session, journal = FakeSession(), Journal()
        real, opened = session.factory, []

        def factory():
            opened.append(1)
            if len(opened) == 5:                     # the precheck and the three checks opened; the transaction does not
                raise OSError("connection refused")
            return real()

        applier = apply_.Applier(factory, tries=1, wait=0, gateway="198.18.1.254")
        with self.assertRaises(apply_.ApplyRefused):
            asyncio.run(applier.apply([write_tests.ALLOWED], journal=journal))
        self.assertEqual(journal.settled, 1)
        self.assertFalse([c for c in session.ran if "cw begin" in c])

    def test_a_confirm_that_may_or_may_not_have_arrived_is_an_unknown_outcome(self):
        session, journal = FakeSession(confirm_fail=TimeoutError("no answer")), Journal()
        # the confirm script has no `cw begin`: it is the one that is told to fail
        with self.assertRaises(apply_.OutcomeUnknown) as caught:
            self.run_apply(session, journal)
        self.assertIn("may or may not have arrived", str(caught.exception))
        self.assertEqual(journal.settled, 0)

    def test_the_deletes_are_sent_with_the_changes(self):
        session = FakeSession()
        asyncio.run(self.applier(session).apply([write_tests.ALLOWED], deletes=[("port-forward", ("rule", "5201"))]))
        script = next(c for c in session.ran if "cw begin" in c)
        self.assertIn("cw delete port-forward rule 5201", script)


class WriteAllowListTest(unittest.TestCase):
    """The allow-list is enforced on the lines that are sent."""

    ALLOWED = (
        "set port-forward rule 5200 description 'dragoman: Plex'",
        "set firewall name WAN_IN rule 5000 state established 'enable'",
        "set firewall name WAN_LOCAL rule 5001 action 'drop'",
        "set service nat rule 5100 type 'masquerade'",
        "set protocols static route '198.19.0.0/24' next-hop '198.18.1.2' distance '5'",
        "set protocols static interface-route '198.19.1.0/24' next-hop-interface 'eth1'",
        "set interfaces ethernet eth1 vif 20 address '198.18.2.2/25'",
        "set service dhcp-server shared-network-name 'dragoman:vlan20' subnet '198.18.2.0/25' lease '3600'",
        "set service dns forwarding listen-on 'eth1.20'",
        "delete firewall name WAN_IN rule 5003",
        "delete protocols static route 198.19.0.0/24",
        "delete port-forward rule 5201",
        "set port-forward rule 5200 description 'dragoman: Kid'\"'\"'s LAN'",
    )
    REFUSED = (
        "set system login user admin level 'admin'",
        "set system host-name 'x'",
        "set interfaces ethernet eth0 address 'dhcp'",
        "set interfaces ethernet eth0 firewall in name 'WAN_IN'",
        "set firewall name WAN_IN default-action 'accept'",
        "set firewall group address-group X address 1.2.3.4",
        "set protocols bgp 65000",
        "set service ssh port 2222",
        "delete firewall",
        "delete firewall name WAN_IN",
        "delete service nat",
        "delete interfaces",
        "commit",
        "set",
        "",
        "reboot",
    )
    INJECTION = (
        "set port-forward rule 5200 description 'x'; reboot",
        "set port-forward rule 5200 description 'x' && reboot",
        "set port-forward rule 5200 description $(reboot)",
        "set port-forward rule 5200 description `reboot`",
        "set port-forward rule 5200 description \"$HOME\"",
        "set port-forward rule 5200 description x|y",
        "set port-forward rule 5200 description x > /config/config.boot",
        "set port-forward rule 5200 description 'x'\nreboot",
        "set port-forward rule 5200 description 'x' #",
        "set port-forward rule 5200 description \\'x",
    )

    def test_a_part_of_the_configuration_the_agent_may_write_is_writable(self):
        for command in self.ALLOWED:
            with self.subTest(command=command):
                self.assertTrue(access.command_writable(command))

    def test_the_rest_of_the_configuration_is_not(self):
        for command in self.REFUSED:
            with self.subTest(command=command):
                self.assertFalse(access.command_writable(command))

    def test_a_value_that_would_start_another_command_is_not_writable(self):
        for command in self.INJECTION:
            with self.subTest(command=command):
                self.assertFalse(access.command_writable(command))

    def test_every_command_the_translator_makes_is_on_the_list(self):
        config = safety.parsed(safety.udapi())
        merged = dict(write_tests.CONFIG)
        merged.update({k: config[k] for k in ("port_forwards", "routes", "nat", "firewall")})
        env = {"EDGEOS_APPLY": "1", **{f"EDGEOS_FEATURE_{n}": "1" for n in
                                       ("NETWORKS", "DHCP", "DNS", "NAT", "FIREWALL", "PORT_FORWARDS", "STATIC_ROUTES")}}
        result = translate.translate(merged, env)
        commands = translate.commands_of(result["changes"])
        self.assertGreater(len(commands), 30)
        self.assertEqual([c for c in commands if not access.command_writable(c)], [])

    def test_the_applier_sends_nothing_when_a_command_is_not_on_the_list(self):
        for command in ("set system login user admin level 'admin'", "set port-forward rule 5200 description 'x'; reboot"):
            with self.subTest(command=command):
                change = translate.Change("port_forward", ("port-forward", ("rule", "5200")), {}, [command])
                session = FakeSession()
                with self.assertRaises(apply_.ApplyRefused) as caught:
                    asyncio.run(apply_.Applier(session.factory).apply([change]))
                self.assertIn("write allow-list", str(caught.exception))
                self.assertEqual(session.ran, [], "not even the precheck was run")

    def test_a_delete_that_is_not_on_the_list_is_not_sent_either(self):
        session = FakeSession()
        with self.assertRaises(apply_.ApplyRefused):
            asyncio.run(apply_.Applier(session.factory).apply([], deletes=[("system", "login")]))
        self.assertEqual(session.ran, [])


class BackendMemoryTest(safety.PushFixture):
    """The backend with its files in a real state directory: pushes, deletions, the record and a lost answer."""

    ENV = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_FIREWALL": "1"}

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def unknown(self):
        return apply_.OutcomeUnknown("the transaction was sent and the connection failed before the answer "
                                     "(timed out): the router may have committed it")

    def test_a_push_whose_answer_was_lost_is_not_sent_again_and_again(self):
        # What the review did: the session timed out after the commit, and the change was sent three times.
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.unknown())
        self.assertIsNone(self.push(backend, self.cfg()))                      # "the push broke off"
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(os.path.exists(self.path("edgeos-pending.json")))
        for _ in range(3):
            self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(backend.last_push["held"] and backend.last_push["pending"])
        self.assertIn("did not hear how it ended", backend.last_push["reason"])

    def test_nor_is_another_config_sent_while_the_router_may_be_committing(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([self.unknown(), self.CONFIRMED])
        self.push(backend, self.cfg("a"))
        self.assertFalse(self.push(backend, self.cfg("b")))
        self.assertEqual(len(self.sent), 1)

    def test_an_agent_that_restarts_while_it_waits_still_knows(self):
        self.outcomes.append(self.unknown())
        self.push(self.Backend(self.tmp.name), self.cfg())
        self.assertFalse(self.push(self.Backend(self.tmp.name), self.cfg()))
        self.assertEqual(len(self.sent), 1)

    def test_once_the_router_has_settled_a_push_that_did_not_take_is_held_like_a_reverted_one(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([self.unknown(), self.CONFIRMED])
        self.push(backend, self.cfg())
        later = time.time() + 5 * 60 + record_.Pending.MARGIN + 5
        with mock.patch.object(record_.time, "time", return_value=later):
            self.assertFalse(self.push(backend, self.cfg()))                   # the router still lacks it: reverted
        self.assertTrue(backend.last_push["reverted"])
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))
        self.assertEqual(len(self.sent), 1)
        with mock.patch.object(record_.time, "time", return_value=later):
            self.assertTrue(self.push(backend, self.cfg("other")))            # a different config goes
        self.assertEqual(len(self.sent), 2)

    def test_once_the_router_has_settled_a_push_it_runs_is_applied_and_forgotten(self):
        class Settled(self.Backend):
            """The router after the push: it already has the controller's firewall."""

            def read_config(inner):
                current = super().read_config()
                first = translate.translate(safety.parsed(safety.udapi()), safety.FIREWALL)
                text = safety.to_configuration(translate.commands_of(first["changes"]))
                mine = seed_(text)
                current["firewall"]["rulesets"] = [r for r in mine["firewall"]["rulesets"]]
                return current

        backend = Settled(self.tmp.name)
        record_.Pending(self.tmp.name).begin(["set a"], 5, now=time.time() - 3600)
        backend = Settled(self.tmp.name)
        self.assertTrue(self.push(backend, json.dumps({"udapi": safety.udapi()})))
        self.assertEqual(self.sent, [])
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))
        self.assertTrue(backend.record.has("firewall_rule", "WAN_IN", "5000"), "and what it runs is recorded")

    def test_a_refusal_before_the_commit_leaves_nothing_pending(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(apply_.ApplyRefused("the router refused the change (a set was refused)"))
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))

    def test_a_push_that_the_router_will_revert_leaves_nothing_pending_and_is_held(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))
        self.assertTrue(os.path.exists(self.path("edgeos-reverted.json")))

    def test_a_confirmed_push_is_recorded_and_forgotten(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))

    def test_the_record_is_written_from_what_the_router_has_after_the_push(self):
        first = translate.translate(safety.parsed(safety.udapi()), safety.FIREWALL)
        after = seed_(safety.to_configuration(translate.commands_of(first["changes"])))
        reads = []

        class Pushing(safety.PushFixture.Backend):
            def read_config(inner):
                reads.append(1)
                if len(reads) == 1:
                    return super().read_config()                  # before the push: the router as it is
                current = super().read_config()
                current["firewall"]["rulesets"] = after["firewall"]["rulesets"]   # after: with the agent's rules
                return current

        backend = Pushing(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, json.dumps({"udapi": safety.udapi()})))
        self.assertEqual(len(reads), 2)
        record = record_.Record(self.tmp.name)
        self.assertTrue(record.known)
        self.assertEqual(record.get("firewall_rule", "WAN_IN", "5000")["action"], "accept")
        self.assertEqual(record.get("firewall_rule", "WAN_LOCAL", "5000")["action"], "accept")
        self.assertEqual(private(self.path("edgeos-written.json")), "0o600")

    def test_a_push_that_is_not_confirmed_records_nothing(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.push(backend, json.dumps({"udapi": safety.udapi()}))
        self.assertFalse(os.path.exists(self.path("edgeos-written.json")))


def forward(port="32400", target="32400", **extra):
    return safety.PortForwardTest.wan_forward(safety.PortForwardTest(), destination={"port": port},
                                              translation={"address": "192.0.2.6", "port": target}, **extra)


def config_text(forwards):
    """The controller's config (as the udapi document the agent is pushed) with these WAN forwards."""
    data = safety.udapi()
    data["firewall/nat"].extend(forwards)
    return json.dumps({"udapi": data})


def router_with(forwards, edit=None):
    """The router's configuration as the seed reads it, with the agent's own forwards on it."""
    data = safety.udapi()
    data["firewall/nat"].extend(forwards)
    first = translate.translate(safety.parsed(data), safety.FORWARDS)
    text = safety.to_configuration(translate.commands_of(first["changes"])) if first["changes"] else ""
    mine = seed_(text) if text else {"port_forwards": {"rules": []}}
    with open(safety.CAPTURE) as fh:
        current = seed_(fh.read())
    current["port_forwards"]["rules"] = mine["port_forwards"]["rules"]
    if edit:
        edit(current)
    return current


class PlannedPushTest(safety.PushFixture):
    """The push the planner makes: nothing for what is right, a replacement for what the controller changed, a deletion
    for what it dropped, and a hold for what was changed by hand."""

    ENV = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_PORT_FORWARDS": "1"}

    def backend(self, before, after=None, written=None):
        """A backend whose router has `before` (and `after` once pushed), with `written` as the record."""
        reads = []
        pushes = self.outcomes

        class Router(safety.PushFixture.Backend):
            def read_config(inner):
                reads.append(1)
                current = copy.deepcopy(after if after is not None and len(self.sent) else before)
                inner._hold_management(current)
                return current

        backend = Router(self.tmp.name)
        if written is not None:
            kinds = list(plan_.FEATURE)
            backend.record.replace(kinds, [o for o in plan_.router_objects(written)
                                           if o["kind"] == "static_route" or own.owns(o["number"], o["description"], o["kind"])])
        return backend

    def test_a_forward_dropped_in_the_controller_is_deleted_on_the_router(self):
        router = router_with([forward()])
        backend = self.backend(router, after=router_with([]), written=router)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [["delete port-forward rule 5200"]])
        self.assertFalse(backend.record.has("port_forward", "", "5200"), "and the record no longer has it")
        self.assertEqual(backend.last_push["deletes"][0]["number"], "5200")

    def test_a_forward_the_controller_changed_is_written_over_and_the_old_one_is_deleted_first(self):
        router = router_with([forward()])
        backend = self.backend(router, after=router_with([forward(target="32410")]), written=router)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text([forward(target="32410")])))
        self.assertEqual(self.sent[0][0], "delete port-forward rule 5200")
        self.assertIn("set port-forward rule 5200 forward-to port '32410'", self.sent[0])
        self.assertEqual(backend.record.get("port_forward", "", "5200")["forward-to"]["port"], "32410")

    def test_nothing_is_sent_for_a_router_that_already_runs_what_the_controller_asks(self):
        router = router_with([forward()])
        backend = self.backend(router, written=router)
        self.assertTrue(self.push(backend, config_text([forward()])))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.last_push["reason"], "there was nothing to change")
        self.assertIn("networks", [item["feature"] for item in backend.last_push["refused"]])
        self.assertEqual(len(backend.last_push["unchanged"]), 1)

    def test_a_forward_changed_by_hand_holds_the_push(self):
        router = router_with([forward()])
        hand = router_with([forward()], lambda cur: cur["port_forwards"]["rules"][0].update(port="32401"))
        backend = self.backend(hand, written=router)
        self.assertFalse(self.push(backend, config_text([forward(target="32410")])))
        self.assertEqual(self.sent, [])
        self.assertTrue(backend.last_push["held"])
        self.assertIn("changed by hand", backend.last_push["reason"])
        self.assertIn("EDGEOS_OVERRIDE=1", backend.last_push["reason"])

    def test_the_override_writes_the_controllers_value_over_a_hand_made_change(self):
        router = router_with([forward()])
        hand = router_with([forward()], lambda cur: cur["port_forwards"]["rules"][0].update(port="32401"))
        backend = self.backend(hand, after=router_with([forward(target="32410")]), written=router)
        self.outcomes.append(self.CONFIRMED)
        with mock.patch.dict(os.environ, {"EDGEOS_OVERRIDE": "1"}):
            self.assertTrue(self.push(backend, config_text([forward(target="32410")])))
        self.assertEqual(self.sent[0][0], "delete port-forward rule 5200")

    def test_without_a_record_a_difference_holds_the_push_and_says_why(self):
        router = router_with([forward()])
        backend = self.backend(router)                                 # no record: lost with the state directory
        self.assertFalse(self.push(backend, config_text([forward(target="32410")])))
        self.assertEqual(self.sent, [])
        self.assertIn("no record of what it wrote", backend.last_push["reason"])

    def test_without_a_record_the_router_that_runs_what_is_asked_is_recorded(self):
        router = router_with([forward()])
        backend = self.backend(router)
        self.assertTrue(self.push(backend, config_text([forward()])))
        self.assertTrue(backend.record.has("port_forward", "", "5200"))

    def test_a_forward_changed_by_hand_that_the_controller_dropped_is_not_deleted(self):
        router = router_with([forward()])
        hand = router_with([forward()], lambda cur: cur["port_forwards"]["rules"][0].update(port="32401"))
        backend = self.backend(hand, written=router)
        self.assertFalse(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [])
        self.assertIn("no longer has it", backend.last_push["drift"][0]["why"])

    def test_the_refused_part_makes_the_push_fail_and_the_rest_is_still_sent(self):
        env = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_PORT_FORWARDS": "1", "EDGEOS_FEATURE_NAT": "1"}
        router = router_with([])
        backend = self.backend(router, after=router)
        self.outcomes.append(self.CONFIRMED)
        data = safety.udapi()
        data["firewall/nat"].append(forward(source={"address": "203.0.113.0/24"}))      # a source limit: refused
        with mock.patch.dict(os.environ, env, clear=False):
            result = backend.apply(json.dumps({"udapi": data}))
        self.assertFalse(result, "a push with a refused part is not a push that worked")
        self.assertIn("port_forwards", [item["feature"] for item in backend.last_push["refused"]])
        self.assertEqual(len(self.sent), 1, "the nat the controller asks for was still written")
        self.assertTrue(any("service nat rule" in c for c in self.sent[0]))

    def test_a_refusal_of_a_feature_that_is_off_does_not_fail_the_push(self):
        # the management network check also runs with every flag off, and reports; it is not owed
        router = router_with([forward()])
        backend = self.backend(router, written=router)
        data = safety.udapi()
        data["interfaces"][-1]["addresses"] = [{"cidr": "192.0.2.9/24", "type": "static", "version": "v4"}]
        data["firewall/nat"].append(forward())
        self.assertTrue(self.push(backend, json.dumps({"udapi": data})))
        self.assertEqual(backend.last_push["reason"], "there was nothing to change")


class KeptConfigTest(safety.PushFixture):
    """The config given while the write path was off is applied when it is turned on."""

    def setUp(self):
        super().setUp()
        self.env_off = {"EDGEOS_FEATURE_NAT": "1"}

    def dry(self, backend, text):
        with mock.patch.dict(os.environ, self.env_off, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            return backend.apply(text)

    def test_a_dry_run_says_it_is_fine_and_keeps_the_config(self):
        backend = self.Backend(self.tmp.name)
        self.assertTrue(self.dry(backend, safety.PushFixture.cfg(self)))
        self.assertTrue(backend.last_push["dry_run"])
        self.assertEqual(backend.unapplied.take(), safety.PushFixture.cfg(self))
        self.assertEqual(private(os.path.join(self.tmp.name, "edgeos-unapplied.json")), "0o600")

    def test_turning_the_write_path_on_applies_it_without_waiting_for_a_change_in_the_controller(self):
        backend = self.Backend(self.tmp.name)
        self.dry(backend, safety.PushFixture.cfg(self))
        self.outcomes.append(self.CONFIRMED)
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}, clear=False):
            backend.tick()
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(backend.unapplied.take(), "and it is not applied again")
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}, clear=False):
            backend.tick()
        self.assertEqual(len(self.sent), 1)

    def test_nothing_is_applied_while_the_write_path_is_off(self):
        backend = self.Backend(self.tmp.name)
        self.dry(backend, safety.PushFixture.cfg(self))
        with mock.patch.dict(os.environ, self.env_off, clear=False):
            os.environ.pop("EDGEOS_APPLY", None)
            backend.tick()
        self.assertEqual(self.sent, [])
        self.assertIsNotNone(backend.unapplied.take())

    def test_a_push_that_did_not_go_through_is_tried_again_after_a_pause_that_doubles(self):
        backend = self.Backend(self.tmp.name)
        self.dry(backend, safety.PushFixture.cfg(self))
        self.outcomes.extend([apply_.ApplyRefused("the checks do not pass before the push"),
                              apply_.ApplyRefused("the checks do not pass before the push"), self.CONFIRMED])
        env = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(edgeos.time, "time", return_value=1000.0):
                backend.tick()
                backend.tick()                                              # too soon: no second try
            self.assertEqual(len(self.sent), 1)
            self.assertEqual(backend._unapplied_wait, backend.UNAPPLIED_FIRST)
            with mock.patch.object(edgeos.time, "time", return_value=1000.0 + backend.UNAPPLIED_FIRST + 1):
                backend.tick()
            self.assertEqual(len(self.sent), 2)
            self.assertEqual(backend._unapplied_wait, 2 * backend.UNAPPLIED_FIRST)
            with mock.patch.object(edgeos.time, "time", return_value=1000.0 + 10 * backend.UNAPPLIED_FIRST):
                backend.tick()
            self.assertEqual(len(self.sent), 3)
        self.assertIsNone(backend.unapplied.take())

    def test_a_config_the_controller_sends_with_the_write_path_on_replaces_the_kept_one(self):
        backend = self.Backend(self.tmp.name)
        self.dry(backend, safety.PushFixture.cfg(self, "old"))
        self.outcomes.append(self.CONFIRMED)
        with mock.patch.dict(os.environ, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_NAT": "1"}, clear=False):
            backend.apply(safety.PushFixture.cfg(self, "new"))
            self.assertIsNone(backend.unapplied.take())
            backend.tick()
        self.assertEqual(len(self.sent), 1, "only the new one")
