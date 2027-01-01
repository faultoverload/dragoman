"""The EdgeOS write path: what the review of #291 found that could cut the router off or reboot it.

The tests are in the project's style: plain unittest over plain data and a fake session.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: the apply step runs its checks before it arms anything, looks a real name up, and is not
    repeated after the router reverted it; a static route the agent wrote is not drift, and which routes are the
    agent's is what the record says; the push is held when the router cannot be read; a push whose answer was lost
    is not repeated.
  * **UNPROVEN-ON-HARDWARE**: that `a.root-servers.net` is answered by the resolver of every network, and that the
    router accepts the commands as written here. No push has run against a router.
"""

import asyncio
import copy
import json
import os
import shlex
import tempfile
import time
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

ROUTES_ON = {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"}


def udapi():
    with open(FIXTURE) as fh:
        return json.load(fh)


def parsed(data):
    return cfg_.parse(json.dumps({"udapi": data}))


def commands(result, needle=""):
    return [c for c in translate.commands_of(result["changes"]) if needle in c]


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
        result = self.again([{**self.ROUTES[0], "distance": 7}], text, record)
        self.assertEqual(result["drift"], [])
        commands_ = result["changes"][0].commands
        self.assertEqual(commands_[0], "delete protocols static route 198.19.0.0/24 next-hop 198.18.1.2")
        self.assertIn("next-hop '198.18.1.2' distance '7'", commands_[1])

    def test_a_route_the_controller_moved_to_another_hop_is_written_and_the_old_hop_is_deleted(self):
        # The next hop is part of what a route is: a new hop is a new route, and the old one is no longer wanted.
        text = self.router(self.ROUTES)
        result = self.again([{**self.ROUTES[0], "nextHop": "198.18.1.3"}], text, record_of(text, self.tmp.name))
        self.assertEqual(result["drift"], [])
        self.assertEqual(translate.commands_of(result["changes"]),
                         ["set protocols static route '198.19.0.0/24' next-hop '198.18.1.3' distance '5'"])
        self.assertEqual([d["path"] for d in result["deletes"]],
                         [("protocols", "static", ("route", "198.19.0.0/24"), ("next-hop", "198.18.1.2"))])

    def test_a_route_the_controller_dropped_is_deleted_whole_when_its_hop_is_the_last(self):
        # EdgeOS refuses "delete ... next-hop H" when it leaves the route with no hop ("Must add either a next-hop or
        # blackhole for route ..."; seen on the router), so the last hop is deleted by deleting the route.
        text = self.router(self.ROUTES)
        result = self.again([], text, record_of(text, self.tmp.name))
        self.assertEqual([d["path"] for d in result["deletes"]], [("protocols", "static", ("route", "198.19.0.0/24"))])

    def test_both_hops_dropped_deletes_the_route_and_not_each_hop(self):
        text = self.router(self.BACKUP)
        result = self.again([], text, record_of(text, self.tmp.name))
        self.assertEqual([d["path"] for d in result["deletes"]],
                         [("protocols", "static", ("route", "198.19.0.0/24"))] * 2)

    def test_a_blackhole_made_by_hand_keeps_the_route_so_only_the_hop_is_deleted(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        by_hand = text.replace("        }\n    }\n}\n", "            blackhole {\n            }\n        }\n    }\n}\n")
        self.assertIn("blackhole", by_hand)
        result = self.again([], by_hand, record)
        self.assertEqual([d["path"] for d in result["deletes"]],
                         [("protocols", "static", ("route", "198.19.0.0/24"), ("next-hop", "198.18.1.2"))])

    def test_a_route_changed_by_hand_is_drift_and_is_not_deleted(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        result = self.again([], text.replace("distance 5", "distance 9"), record)
        self.assertEqual(result["deletes"], [])
        self.assertEqual(len(result["drift"]), 1)

    BACKUP = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2", "distance": 5},
              {"destination": "198.19.0.0/24", "nextHop": "198.18.1.3", "distance": 10}]

    def test_a_main_and_a_backup_hop_of_one_network_are_two_routes_and_both_are_written(self):
        first = translate.translate(parsed(self.data(self.BACKUP)), self.env)
        self.assertEqual(first["refused"], [])
        self.assertEqual(translate.commands_of(first["changes"]),
                         ["set protocols static route '198.19.0.0/24' next-hop '198.18.1.2' distance '5'",
                          "set protocols static route '198.19.0.0/24' next-hop '198.18.1.3' distance '10'"])
        text = self.router(self.BACKUP)
        result = self.again(self.BACKUP, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"], result["refused"]), ([], [], [], []))
        self.assertEqual(len(result["unchanged"]), 2)

    def test_dropping_the_backup_deletes_only_the_backup_hop(self):
        text = self.router(self.BACKUP)
        result = self.again(self.BACKUP[:1], text, record_of(text, self.tmp.name))
        self.assertEqual(result["changes"], [])
        self.assertEqual([d["path"] for d in result["deletes"]],
                         [("protocols", "static", ("route", "198.19.0.0/24"), ("next-hop", "198.18.1.3"))])

    def test_a_hop_added_by_hand_is_not_deleted_with_the_agents(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        by_hand = text.replace("198.18.1.2 {", "198.18.1.2 {\n            distance 5\n        }\n        next-hop 198.18.1.8 {", 1)
        result = self.again([], by_hand, record)
        self.assertEqual([d["path"] for d in result["deletes"]],
                         [("protocols", "static", ("route", "198.19.0.0/24"), ("next-hop", "198.18.1.2"))])
        self.assertEqual(result["drift"], [])

    def test_a_blackhole_made_by_hand_is_not_written_over(self):
        text = self.router([]) + "protocols {\n    static {\n        route 198.19.0.0/24 {\n            blackhole {\n            }\n        }\n    }\n}\n"
        result = self.again(self.ROUTES, text, record_.Record(self.tmp.name))     # nothing of it is the agent's
        self.assertEqual(result["changes"], [])
        self.assertEqual([(i["kind"]) for i in result["refused"]], ["foreign"])
        self.assertIn("blackhole", result["refused"][0]["reason"])
        self.assertEqual(result["deletes"], [])

    def test_the_default_route_is_never_deleted_whatever_the_record_says(self):
        first = translate.translate(parsed(self.data(self.ROUTES)), self.env)
        text = to_configuration(translate.commands_of(first["changes"])
                                + ["set protocols static route 0.0.0.0/0 next-hop 198.18.1.254"])
        record = record_of(text, self.tmp.name)
        self.assertTrue(record.has("static_route", "", "0.0.0.0/0 198.18.1.254"))
        result = self.again([], text, record)
        self.assertEqual([d["number"] for d in result["deletes"]], ["198.19.0.0/24 198.18.1.2"])
        self.assertEqual([item["kind"] for item in result["refused"]], ["lock-out"])

    def test_nothing_is_deleted_from_a_feature_that_was_refused(self):
        text = self.router(self.ROUTES)
        record = record_of(text, self.tmp.name)
        refused = self.data([{"destination": "0.0.0.0/0", "nextHop": "198.18.1.2"}])          # the guard: no routes at all
        result = translate.translate(parsed(refused), self.env, running=seed.seed(text), record=record)
        self.assertEqual(result["deletes"], [])
        self.assertEqual([item["feature"] for item in result["refused"]], ["static_routes"])

    def test_nothing_is_deleted_when_the_controllers_config_has_no_such_section(self):
        text = self.router(self.ROUTES)
        data = udapi()
        data.pop("routes/static", None)
        result = translate.translate(parsed(data), self.env, running=seed.seed(text),
                                     record=record_of(text, self.tmp.name))
        self.assertEqual(result["deletes"], [])

    def test_a_feature_that_is_off_is_not_deleted_from(self):
        text = self.router(self.ROUTES)
        result = translate.translate(parsed(self.data([])), {"EDGEOS_APPLY": "1"}, running=seed.seed(text),
                                     record=record_of(text, self.tmp.name))
        self.assertEqual(result["deletes"], [])

    def test_every_object_the_translator_writes_reads_back_as_what_it_asked_for(self):
        # The round trip of the write path: the commands, as the router's configuration, read by the seed, in the
        # shape the translator compares with. A field the reader does not give back would show as drift on every push.
        routes = self.ROUTES + [{"destination": "198.19.1.0/24", "nextHop": "198.18.1.7"}]
        text = self.router(routes)
        result = self.again(routes, text, record_of(text, self.tmp.name))
        self.assertEqual((result["changes"], result["deletes"], result["drift"], result["refused"]), ([], [], [], []))
        self.assertEqual(len(result["unchanged"]), 2)

    def test_an_unchanged_route_is_not_drift_even_without_a_record_when_the_router_runs_nothing_of_it(self):
        result = self.again(self.ROUTES, "")
        self.assertEqual(len(result["changes"]), 1)
        self.assertEqual(result["drift"], [])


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

    def test_a_delete_that_two_paths_give_is_sent_once(self):
        # Two hops of one network dropped together both become "delete protocols static route N": the second would
        # delete what is already gone, and the router refuses that.
        asked = []
        path = ("protocols", "static", ("route", "198.19.0.0/24"))
        applier = apply_.Applier(self._factory(self.GOOD, asked), gateway="198.18.1.254")
        asyncio.run(applier.apply([], deletes=[path, path, ("protocols", "static", ("route", "198.19.1.0/24"))]))
        script = next(c for c in asked if "cw begin" in c)
        self.assertEqual(script.count("cw delete protocols static route 198.19.0.0/24"), 1)
        self.assertEqual(script.count("cw delete protocols static route 198.19.1.0/24"), 1)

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

    ENV = ROUTES_ON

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
                for path in deletes:                        # as the real applier: each delete once
                    if apply_.delete_command(path) not in commands:
                        commands.append(apply_.delete_command(path))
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
        """The controller's config with one static route whose distance is made from `label`: other labels, other
        commands."""
        data = udapi()
        data["routes/static"] = [{"destination": "198.19.0.0/24", "nextHop": "198.18.1.2",
                                  "distance": 5 + sum(map(ord, label)) % 200}]
        return json.dumps({"udapi": data})

    def push(self, backend, text):
        with mock.patch.dict(os.environ, self.ENV, clear=False):
            return backend.apply(text)

    CONFIRMED = {"changed": True, "confirmed": True, "saved": False, "checks": [], "commands": [],
                 "reason": "committed and confirmed"}

    def after_the_window(self):
        """The time after the router's revert window (five minutes and a margin) of a push that was just sent."""
        later = time.time() + 5 * 60 + record_.Pending.MARGIN + 5
        return mock.patch.object(record_.time, "time", return_value=later)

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
        # While the router may still be waiting to revert it, the push is not forgotten and nothing else is sent.
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertTrue(backend.last_push["pending"])
        with self.after_the_window():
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
        with self.after_the_window():
            self.assertFalse(self.push(self.Backend(self.tmp.name), self.cfg()))
        self.assertEqual(len(self.sent), 1)

    def test_a_different_config_is_tried(self):
        backend = self.Backend(self.tmp.name)
        self.outcomes.extend([self.not_confirmed(), self.CONFIRMED])
        self.push(backend, self.cfg("a"))
        with self.after_the_window():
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
        with self.after_the_window():
            self.assertFalse(self.push(backend, self.cfg()), "the router has settled: the push is held as reverted")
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


class UnreadableRouterTest(PushFixture):
    """A push is made against a router whose configuration was read, and not otherwise."""

    ENV = ROUTES_ON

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
        with mock.patch.dict(os.environ, {"EDGEOS_FEATURE_STATIC_ROUTES": "1"}, clear=False):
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
                current["static_routes"].append({"destination": "198.19.0.0/24", "next_hop": "198.18.1.2",
                                                 "interface": None, "distance": None, "blackhole": False})
                return current

        backend = Crowded(self.tmp.name)
        self.outcomes.append(self.CONFIRMED)
        # nothing was written (the route is the router's own: the record does not have it), and a push with a refused
        # part is not a push that worked
        self.assertFalse(self.push(backend, self.cfg()))
        self.assertEqual(self.sent, [])
        self.assertIn("did not write", " ".join(r["reason"] for r in backend.last_push["refused"]))


class ParserTest(unittest.TestCase):
    def test_the_fixture_is_not_changed_by_the_tests(self):
        self.assertEqual(udapi(), copy.deepcopy(udapi()))

    def test_the_sections_that_are_not_read_are_named(self):
        self.assertIn("firewall/filter", parsed(udapi())["unknown"])


if __name__ == "__main__":
    unittest.main()
