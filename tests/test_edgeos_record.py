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

ROUTES_ON = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}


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

    def test_the_router_shows_whether_a_pending_push_took(self):
        route = {"kind": "static_route", "scope": "", "number": "198.19.0.0/24",
                 "fields": {"destination": "198.19.0.0/24", "next-hop": "198.18.1.2"}}
        pending = record_.Pending(self.dir)
        pending.expect = {"present": [route], "absent": ["static_route||198.19.1.0/24"]}
        pending.begin(["set a"], 5)
        pending = record_.Pending(self.dir)                                    # as after a restart
        there = [{**route}]
        self.assertTrue(pending.took(there, plan_.same))
        self.assertFalse(pending.took([], plan_.same), "the route is not there")
        self.assertFalse(pending.took([{**route, "fields": {**route["fields"], "next-hop": "198.18.1.9"}}], plan_.same))
        self.assertFalse(pending.took(there + [{"kind": "static_route", "scope": "", "number": "198.19.1.0/24",
                                                "fields": {}}], plan_.same), "a route it deleted is still there")

    def test_a_push_written_down_without_what_it_was_to_leave_is_not_taken_for_applied(self):
        pending = record_.Pending(self.dir)
        pending.begin(["set a"], 5)
        self.assertFalse(pending.took([], plan_.same))
        self.assertFalse(pending.took([{"kind": "static_route", "scope": "", "number": "x", "fields": {}}], plan_.same))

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
        asyncio.run(self.applier(session).apply([write_tests.ALLOWED], deletes=[("protocols", "static", ("route", "198.19.1.0/24"))]))
        script = next(c for c in session.ran if "cw begin" in c)
        self.assertIn("cw delete protocols static route 198.19.1.0/24", script)


class WriteAllowListTest(unittest.TestCase):
    """The allow-list is enforced on the lines that are sent."""

    ALLOWED = (
        "set protocols static route '198.19.0.0/24' next-hop '198.18.1.2' distance '5'",
        "delete protocols static route 198.19.0.0/24",
        "delete protocols static route 198.19.0.0/24 next-hop 198.18.1.2",
        "set protocols static route '198.19.0.0/24' next-hop 'a'\"'\"'b'",
    )
    REFUSED = (
        # the parts of the configuration a later feature will be allowed to write: not yet
        "set port-forward rule 5200 description 'dragoman: Plex'",
        "set firewall name WAN_IN rule 5000 state established 'enable'",
        "set service nat rule 5100 type 'masquerade'",
        "set interfaces ethernet eth1 vif 20 address '198.18.2.2/25'",
        "set service dhcp-server shared-network-name 'dragoman:vlan20' subnet '198.18.2.0/25' lease '3600'",
        "set service dns forwarding listen-on 'eth1.20'",
        # the route through an interface: refused by the translator, and not on the list either
        "set protocols static interface-route '198.19.1.0/24' next-hop-interface 'eth1'",
        "delete protocols static interface-route 198.19.1.0/24",
        # and what no feature may write
        "set system login user admin level 'admin'",
        "set system host-name 'x'",
        "set interfaces ethernet eth0 address 'dhcp'",
        "set protocols bgp 65000",
        "set service ssh port 2222",
        "delete protocols",
        "delete protocols static",
        "delete firewall",
        "commit",
        "set",
        "",
        "reboot",
    )
    INJECTION = (
        "set protocols static route 198.19.0.0/24 next-hop '198.18.1.2'; reboot",
        "set protocols static route 198.19.0.0/24 next-hop '198.18.1.2' && reboot",
        "set protocols static route 198.19.0.0/24 next-hop $(reboot)",
        "set protocols static route 198.19.0.0/24 next-hop `reboot`",
        "set protocols static route 198.19.0.0/24 next-hop \"$HOME\"",
        "set protocols static route 198.19.0.0/24 next-hop x|y",
        "set protocols static route 198.19.0.0/24 next-hop x > /config/config.boot",
        "set protocols static route 198.19.0.0/24 next-hop '198.18.1.2'\nreboot",
        "set protocols static route 198.19.0.0/24 next-hop '198.18.1.2' #",
        "set protocols static route 198.19.0.0/24 next-hop \\'x",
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
        data = safety.udapi()
        data["routes/static"] = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 5},
                                 {"destination": "198.19.1.0/24", "nextHop": "198.18.1.3"}]
        result = translate.translate(safety.parsed(data), ROUTES_ON)
        commands = translate.commands_of(result["changes"])
        self.assertEqual(len(commands), 2)
        self.assertEqual([c for c in commands if not access.command_writable(c)], [])

    def test_the_applier_sends_nothing_when_a_command_is_not_on_the_list(self):
        for command in ("set system login user admin level 'admin'", "set protocols static route 198.19.0.0/24 next-hop 198.18.1.2; reboot"):
            with self.subTest(command=command):
                change = translate.Change("static_route", ("protocols", "static", ("route", "198.19.0.0/24")), {}, [command])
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

    ENV = ROUTES_ON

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
            """The router after the push: it already has the controller's route."""

            def read_config(inner):
                return router_with(ROUTE)

        pending = record_.Pending(self.tmp.name)
        pending.expect = {"present": [{"kind": "static_route", "scope": "", "number": KEY,
                                       "fields": {"destination": "198.19.0.0/24", "next-hop": "198.18.1.2",
                                                  "distance": "5"}}], "absent": []}
        pending.begin(["set a"], 5, now=time.time() - 3600)
        backend = Settled(self.tmp.name)
        self.assertTrue(self.push(backend, config_text(ROUTE)))
        self.assertEqual(self.sent, [])
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))
        self.assertTrue(backend.record.has("static_route", "", KEY), "and what it runs is recorded")

    def test_a_refusal_before_the_commit_leaves_nothing_pending(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(apply_.ApplyRefused("the router refused the change (a set was refused)"))
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))

    def test_a_push_that_the_router_will_revert_stays_pending_until_the_router_has_settled_and_is_held(self):
        # The router reverts an unconfirmed commit after its window (a reboot into the saved configuration). Until it
        # has, the agent does not know which configuration the router has, so the push is not forgotten.
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertTrue(os.path.exists(self.path("edgeos-pending.json")))
        self.assertTrue(os.path.exists(self.path("edgeos-reverted.json")))
        with self.after_the_window():
            self.assertFalse(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")), "settled once the router has had its time")
        self.assertTrue(backend.last_push["reverted"])

    def test_a_route_the_router_still_has_while_it_waits_to_revert_is_not_recorded_as_right(self):
        # The router still shows the pushed route until its revert (it is in the running configuration for five
        # minutes). A try in that time must not read "nothing to change" and write the route into the record: after the
        # revert the record would say the agent has a route the router no longer has.
        reads = []

        class Waiting(self.Backend):
            def read_config(inner):
                reads.append(1)
                current = router_with([] if len(reads) == 1 else ROUTE)    # the pushed route, not yet reverted
                inner._hold_management(current)
                return current

        backend = Waiting(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.assertFalse(self.push(backend, config_text(ROUTE)))
        self.assertFalse(self.push(backend, config_text(ROUTE)))
        self.assertTrue(backend.last_push["held"] and backend.last_push["pending"])
        self.assertIn("did not hear how it ended", backend.last_push["reason"])
        self.assertEqual(len(self.sent), 1)
        self.assertFalse(backend.record.has("static_route", "", KEY))
        self.assertFalse(os.path.exists(self.path("edgeos-written.json")))

    def test_after_the_revert_window_a_route_the_router_went_back_on_is_not_the_agents(self):
        class Reverted(self.Backend):
            def read_config(inner):
                current = router_with([])                        # the router went back to its saved configuration
                inner._hold_management(current)
                return current

        backend = Reverted(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.assertFalse(self.push(backend, config_text(ROUTE)))
        with self.after_the_window():
            self.assertFalse(self.push(backend, config_text(ROUTE)))
        self.assertFalse(backend.record.has("static_route", "", KEY))
        self.assertTrue(backend.last_push["reverted"])

    def test_a_route_a_router_kept_after_its_window_is_the_agents(self):
        reads = []

        class Kept(self.Backend):
            def read_config(inner):
                reads.append(1)
                current = router_with([] if len(reads) == 1 else ROUTE)    # the router did not revert: it has the route
                inner._hold_management(current)
                return current

        backend = Kept(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.push(backend, config_text(ROUTE))
        with self.after_the_window():
            self.push(backend, config_text(ROUTE))
        self.assertTrue(backend.record.has("static_route", "", KEY), "it is there, so it is recorded as the agent's")

    def test_a_confirmed_push_is_recorded_and_forgotten(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, self.cfg()))
        self.assertFalse(os.path.exists(self.path("edgeos-pending.json")))

    def test_the_record_is_written_from_what_the_router_has_after_the_push(self):
        reads = []

        class Pushing(safety.PushFixture.Backend):
            def read_config(inner):
                reads.append(1)
                if len(reads) == 1:
                    return super().read_config()                  # before the push: the router as it is
                return router_with(ROUTE)                         # after: with the agent's route

        backend = Pushing(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text(ROUTE)))
        self.assertEqual(len(reads), 2)
        record = record_.Record(self.tmp.name)
        self.assertTrue(record.known)
        self.assertEqual(record.get("static_route", "", KEY)["next-hop"], "198.18.1.2")
        self.assertEqual(private(self.path("edgeos-written.json")), "0o600")

    def test_a_push_that_is_not_confirmed_records_nothing(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.append(self.not_confirmed())
        self.push(backend, config_text(ROUTE))
        self.assertFalse(os.path.exists(self.path("edgeos-written.json")))


ROUTE = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 5}]
KEY = "198.19.0.0/24 198.18.1.2"            # a route is its network and its next hop


def config_text(routes):
    """The controller's config (as the udapi document the agent is pushed) with these static routes."""
    data = safety.udapi()
    data["routes/static"] = copy.deepcopy(routes)
    return json.dumps({"udapi": data})


def router_with(routes, edit=None):
    """The router's configuration as the seed reads it, with the agent's own routes on it."""
    data = safety.udapi()
    data["routes/static"] = copy.deepcopy(routes)
    first = translate.translate(safety.parsed(data), ROUTES_ON)
    with open(safety.CAPTURE) as fh:
        current = seed_(fh.read())
    if first["changes"]:
        mine = seed_(safety.to_configuration(translate.commands_of(first["changes"])))
        current["static_routes"] = list(current["static_routes"]) + list(mine["static_routes"])
    if edit:
        edit(current)
    return current


class PlannedPushTest(safety.PushFixture):
    """The push the planner makes: nothing for what is right, a replacement for what the controller changed, a deletion
    for what it dropped, and a hold for what was changed by hand."""

    ENV = ROUTES_ON

    def backend(self, before, after=None, written=None):
        """A backend whose router has `before` (and `after` once pushed), with `written` as the record."""
        class Router(safety.PushFixture.Backend):
            def read_config(inner):
                current = copy.deepcopy(after if after is not None and len(self.sent) else before)
                inner._hold_management(current)
                return current

        backend = Router(self.tmp.name)
        if written is not None:
            backend.record.replace(list(plan_.FEATURE), [o for o in plan_.router_objects(written)
                                                         if o["kind"] == "static_route"
                                                         and o["number"] == KEY])
        return backend

    def hand(self, **changes):
        def edit(current):
            route = next(r for r in current["static_routes"] if r["destination"] == "198.19.0.0/24")
            route.update(changes)
        return router_with(ROUTE, edit)

    def test_a_route_dropped_in_the_controller_is_deleted_on_the_router(self):
        router = router_with(ROUTE)
        backend = self.backend(router, after=router_with([]), written=router)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [["delete protocols static route 198.19.0.0/24"]], "its last hop: the whole route")
        self.assertFalse(backend.record.has("static_route", "", KEY), "and the record no longer has it")
        self.assertEqual(backend.last_push["deletes"][0]["number"], KEY)

    def test_a_route_the_controller_changed_is_written_over_and_the_old_one_is_deleted_first(self):
        changed = [{**ROUTE[0], "distance": 7}]
        router = router_with(ROUTE)
        backend = self.backend(router, after=router_with(changed), written=router)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text(changed)))
        self.assertEqual(self.sent[0][0], "delete protocols static route 198.19.0.0/24 next-hop 198.18.1.2")
        self.assertIn("set protocols static route '198.19.0.0/24' next-hop '198.18.1.2' distance '7'", self.sent[0])
        self.assertEqual(backend.record.get("static_route", "", KEY)["distance"], "7")

    def test_both_hops_of_a_network_dropped_together_send_one_delete_of_the_route(self):
        # Two hops are two deletes of the same route ("delete protocols static route N"); the second would delete what is
        # already gone, which the router refuses, and the whole push would be refused each time.
        both = [ROUTE[0], {**ROUTE[0], "nextHop": "198.18.1.3", "distance": 10}]
        router = router_with(both)
        backend = self.backend(router, after=router_with([]), written=router)
        backend.record.replace(list(plan_.FEATURE), [o for o in plan_.router_objects(router) if o["kind"] == "static_route"
                                                     and o["fields"].get("destination") == "198.19.0.0/24"])
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [["delete protocols static route 198.19.0.0/24"]])
        self.assertEqual(len(backend.last_push["deletes"]), 2, "both routes are gone from the record")
        self.assertFalse(backend.record.has("static_route", "", KEY))
        self.assertFalse(backend.record.has("static_route", "", "198.19.0.0/24 198.18.1.3"))

    def test_a_push_with_two_deletes_of_one_route_that_the_router_reverted_is_held_as_the_same_push(self):
        # The digest of what is held is the digest of what was sent: the route is deleted once, so it is counted once.
        both = [ROUTE[0], {**ROUTE[0], "nextHop": "198.18.1.3", "distance": 10}]
        router = router_with(both)
        backend = self.backend(router, written=router)                 # the router went back to what it had
        backend.record.replace(list(plan_.FEATURE), [o for o in plan_.router_objects(router) if o["kind"] == "static_route"
                                                     and o["fields"].get("destination") == "198.19.0.0/24"])
        self.outcomes.append(apply_.OutcomeUnknown("the connection was lost before the answer"))
        self.assertIsNone(self.push(backend, config_text([])))
        with self.after_the_window():                  # settled: it did not take, and the same commands are held
            self.assertFalse(self.push(backend, config_text([])))
            self.assertFalse(self.push(backend, config_text([])))
        self.assertEqual(len(self.sent), 1, "the same commands are not sent again")
        self.assertTrue(backend.last_push["reverted"])

    def test_a_route_moved_to_another_hop_is_one_commit_of_a_set_and_a_delete_of_that_hop(self):
        moved = [{**ROUTE[0], "nextHop": "198.18.1.3"}]
        router = router_with(ROUTE)
        backend = self.backend(router, after=router_with(moved), written=router)
        self.outcomes.append(self.CONFIRMED)
        self.assertTrue(self.push(backend, config_text(moved)))
        self.assertEqual(sorted(self.sent[0]),
                         sorted(["set protocols static route '198.19.0.0/24' next-hop '198.18.1.3' distance '5'",
                                 "delete protocols static route 198.19.0.0/24 next-hop 198.18.1.2"]))
        self.assertTrue(backend.record.has("static_route", "", "198.19.0.0/24 198.18.1.3"))
        self.assertFalse(backend.record.has("static_route", "", KEY))

    def test_nothing_is_sent_for_a_router_that_already_runs_what_the_controller_asks(self):
        router = router_with(ROUTE)
        backend = self.backend(router, written=router)
        self.assertTrue(self.push(backend, config_text(ROUTE)))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.last_push["reason"], "there was nothing to change")
        self.assertEqual(len(backend.last_push["unchanged"]), 1)

    def test_a_route_changed_by_hand_holds_the_push(self):
        router = router_with(ROUTE)
        backend = self.backend(self.hand(distance=9), written=router)
        self.assertFalse(self.push(backend, config_text([{**ROUTE[0], "distance": 7}])))
        self.assertEqual(self.sent, [])
        self.assertTrue(backend.last_push["held"])
        self.assertIn("changed by hand", backend.last_push["reason"])
        self.assertIn("EDGEOS_OVERRIDE=1", backend.last_push["reason"])

    def test_the_override_writes_the_controllers_value_over_a_hand_made_change(self):
        router = router_with(ROUTE)
        changed = [{**ROUTE[0], "distance": 7}]
        backend = self.backend(self.hand(distance=9), after=router_with(changed), written=router)
        self.outcomes.append(self.CONFIRMED)
        with mock.patch.dict(os.environ, {"EDGEOS_OVERRIDE": "1"}):
            self.assertTrue(self.push(backend, config_text(changed)))
        self.assertEqual(self.sent[0][0], "delete protocols static route 198.19.0.0/24 next-hop 198.18.1.2")

    def test_without_a_record_a_route_that_is_there_is_not_the_agents_and_is_not_written_over(self):
        router = router_with(ROUTE)
        backend = self.backend(router)                                 # no record: lost with the state directory
        self.assertFalse(self.push(backend, config_text([{**ROUTE[0], "distance": 7}])))
        self.assertEqual(self.sent, [])
        self.assertIn("did not write", backend.last_push["refused"][-1]["reason"])

    def test_a_route_changed_by_hand_that_the_controller_dropped_is_not_deleted(self):
        router = router_with(ROUTE)
        backend = self.backend(self.hand(distance=9), written=router)
        self.assertFalse(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [])
        self.assertIn("no longer has it", backend.last_push["drift"][0]["why"])

    def test_with_the_override_a_hand_changed_route_the_controller_dropped_stays_and_stays_in_the_record(self):
        router = router_with(ROUTE)
        hand = self.hand(distance=9)
        backend = self.backend(hand, written=router)
        with mock.patch.dict(os.environ, {"EDGEOS_OVERRIDE": "1"}):
            self.assertTrue(self.push(backend, config_text([])))
        self.assertEqual(self.sent, [], "nothing is deleted, and an empty commit is not armed")
        self.assertEqual(backend.last_push["reason"], "there was nothing to change")
        # still the agent's, as it wrote it (distance 5), so what was done by hand is not taken for the agent's own
        self.assertEqual(backend.record.get("static_route", "", KEY)["distance"], "5")
        # without the override the next try holds again: the record was not made to agree with the hand-made change
        self.assertFalse(self.push(backend, config_text([])))
        self.assertIn("no longer has it", backend.last_push["drift"][0]["why"])

    def test_a_refused_part_makes_the_push_fail(self):
        # a default route is the guard's: the feature is refused, and nothing the agent wrote is deleted for it
        router = router_with(ROUTE)
        backend = self.backend(router, written=router)
        bad = ROUTE + [{"destination": "0.0.0.0/0", "nextHop": "198.18.1.2"}]
        self.assertFalse(self.push(backend, config_text(bad)))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.last_push["refused"][0]["feature"], "static_routes")

    def test_a_push_with_a_refused_part_is_sent_and_is_not_a_push_that_worked(self):
        foreign = {"destination": "198.19.9.0/24", "nextHop": "198.18.1.5"}
        theirs = router_with([foreign])                                # on the router, and not in the record
        backend = self.backend(theirs, after=router_with([foreign] + ROUTE))
        self.outcomes.append(self.CONFIRMED)
        self.assertFalse(self.push(backend, config_text(ROUTE + [foreign])))
        self.assertEqual(len(self.sent), 1, "the route that could be written was")
        self.assertTrue(any("198.19.0.0/24" in c for c in self.sent[0]))
        self.assertFalse(any("198.19.9.0/24" in c for c in self.sent[0]))
        self.assertIn("did not write", backend.last_push["refused"][0]["reason"])

    def test_a_refusal_of_a_feature_that_is_off_does_not_fail_the_push(self):
        router = router_with(ROUTE)
        backend = self.backend(router, written=router)
        data = safety.udapi()
        data["routes/static"] = copy.deepcopy(ROUTE)
        with mock.patch.dict(os.environ, self.ENV, clear=False):
            result = backend.apply(json.dumps({"udapi": data}))
        self.assertTrue(result)
        self.assertEqual(backend.last_push["reason"], "there was nothing to change")


class KeptConfigTest(safety.PushFixture):
    """The config given while the write path was off is applied when it is turned on."""

    def setUp(self):
        super().setUp()
        self.env_off = {"EDGEOS_FEATURE_STATIC_ROUTES": "1"}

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

    def test_a_new_adoption_or_a_forgotten_device_drops_the_kept_config(self):
        # The kept config is the old controller's view: after a new adoption its routes must not be sent.
        for event in ("adopted", "forgotten"):
            with self.subTest(event=event):
                backend = self.Backend(self.tmp.name)
                self.dry(backend, safety.PushFixture.cfg(self))
                self.assertIsNotNone(backend.unapplied.take())
                backend._unapplied_wait, backend._unapplied_next = 600, time.time() + 600
                getattr(backend, event)()
                self.assertIsNone(backend.unapplied.take())
                self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "edgeos-unapplied.json")))
                self.assertEqual(backend._unapplied_wait, 0)
                with mock.patch.dict(os.environ, ROUTES_ON, clear=False):
                    backend.tick()
                self.assertEqual(self.sent, [], "nothing of the old controller is sent")

    def test_turning_the_write_path_on_applies_it_without_waiting_for_a_change_in_the_controller(self):
        backend = self.Backend(self.tmp.name)
        self.dry(backend, safety.PushFixture.cfg(self))
        self.outcomes.append(self.CONFIRMED)
        with mock.patch.dict(os.environ, ROUTES_ON, clear=False):
            backend.tick()
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(backend.unapplied.take(), "and it is not applied again")
        with mock.patch.dict(os.environ, ROUTES_ON, clear=False):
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
        env = ROUTES_ON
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
        with mock.patch.dict(os.environ, ROUTES_ON, clear=False):
            backend.apply(safety.PushFixture.cfg(self, "new"))
            self.assertIsNone(backend.unapplied.take())
            backend.tick()
        self.assertEqual(len(self.sent), 1, "only the new one")
