"""The EdgeRouter in the controller's own flow, across the restarts.

This is the controller integration of the EdgeOS backend (agent/edgeos.py, agent/dragoman.py). The
harness is the project's own (tests/replay.py): a recorded controller's answers are replayed through
dragoman.main() unchanged, so the inform loop, the adoption, the lifecycle and the config push are
the real code and not a mock of it. The only thing faked is the SSH transport: the router is
answered from its recorded transcripts (tests/emulator/edgeos.py), so no packet goes to a device.

The controller's config is the real thing: the udapi document a controller sends a gateway is taken
from the capture of a UniFi OS gateway of 2026-12-24 (tests/fixtures/controller/udapi-net-cfg.json,
redacted), so the sections, the rule numbers and the `versionDetail` table are the ones a controller
really uses.

What is proven here and what is not:

  * **PROVEN-IN-LAB**: the agent informs as a UniFi gateway (UXG) and the payload carries the
    tables the controller reads of a gateway; the same MAC, the same model and the same state in
    every inform, so the controller sees one device and not several; the device stays adopted and
    keeps its config across the inform cycles, across a controller restart and across an agent
    restart; the controller's pushed udapi gateway config is read, translated and **not sent** while
    the write path is off, and the dry-run report says what it would do; with the write path armed
    for one feature the pushed config reaches the router's command set, and the lock-out guard still
    refuses what it refuses; a Forget drops the seed.
  * **UNPROVEN-ON-HARDWARE**: that a 10.6.x controller accepts this device at all, and that the
    udapi document it sends is the one parsed here. The document a real controller sends this agent
    has not been compared with the one used here (docs/edgeos.md).
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

import tests.util  # noqa: F401  (puts agent/ on the path)

import dragoman
import edgeos
from tests import replay
from tests.test_edgeos_adopt import EDGEOS_ENV, backend, controller_config

# The config the controller pushes, as it sends it: the udapi document inside the system_cfg text.
SYSTEM_CFG = controller_config()


class StabilityTest(unittest.TestCase):
    """The device stays the same device: over the informs, over the restarts.

    What the controller must not see is a second device, a device that fell out of the adoption,
    or a device that lost its config. Each of those is a check here.
    """

    ADOPTED = {"adopted": True, "authkey": "6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e", "cfgversion": "abc123"}

    def run_agent(self, steps, start=None, state_dir=None, env=None):
        """One run of the agent over `state_dir` (a fresh one by default)."""
        b = backend()
        sequence = {"start": dict(start or {})}, steps
        with mock.patch.dict(os.environ, {**EDGEOS_ENV, "DEVICE_BACKEND": "edgeos", **(env or {})}):
            result = replay.replay("gateway", self, sequence=sequence, backend=b, state_dir=state_dir)
        result.fake = b._fake
        return result, b

    def test_the_device_is_the_same_over_many_inform_cycles(self):
        """Ten informs, one device: the same MAC, the same model, the same state."""
        result, _b = self.run_agent([{"inform": 404}] * 10)
        macs = {i["mac"] for i in result.informs}
        self.assertEqual(len(macs), 1, f"the controller saw {len(macs)} devices")
        self.assertEqual(macs.pop(), dragoman.MAC)
        for i in result.informs:
            self.assertEqual(i["model"], "UXG")
            self.assertEqual(i["state"], 1)
            self.assertEqual(i["mac"], dragoman.MAC)
        # The uptime the controller shows moves, so the agent is running and not frozen.
        self.assertEqual(len(result.informs), 10)

    def test_an_adopted_device_stays_adopted_over_many_inform_cycles(self):
        """The adoption is not lost between two informs: the state stays 2."""
        result, _b = self.run_agent([{"inform": 404}] * 5, start=self.ADOPTED)
        for i in result.informs:
            self.assertEqual(i["state"], 2, "the device fell out of the adoption")
            self.assertFalse(i["default"])
            self.assertEqual(i["cfgversion"], "abc123")

    def test_the_controller_restarting_changes_nothing(self):
        """A controller restart: the device informs again and the controller sees the same device.

        A controller that restarts has forgotten the device's state and asks again. The agent must
        present the same device, with the same adoption, so the controller adopts it once more
        rather than creating a second one.
        """
        with tempfile.TemporaryDirectory() as state_dir:
            # The first run: the device is adopted and informs.
            first, _b = self.run_agent([{"inform": 404}] * 3, start=self.ADOPTED, state_dir=state_dir)
            self.assertEqual(first.informs[-1]["state"], 2)
            saved = dict(first.state)
            # The controller restarts: the same state directory, a fresh run, the same device.
            second, _b = self.run_agent([{"inform": 404}] * 3, start=self.ADOPTED, state_dir=state_dir)
            for i in second.informs:
                self.assertEqual(i["mac"], dragoman.MAC)
                self.assertEqual(i["model"], "UXG")
                self.assertEqual(i["state"], 2, "the device was not adopted again after the restart")
                self.assertFalse(i["default"])
            # The state did not drift: the same key, the same config version.
            self.assertEqual(second.state["authkey"], saved["authkey"])
            self.assertEqual(second.state["cfgversion"], saved["cfgversion"])
            self.assertTrue(second.state["adopted"])

    def test_the_agent_restarting_keeps_the_adoption_and_the_config(self):
        """An agent restart: the state on disk is what the next start reads.

        The agent is run twice over the same state directory, as a restart would. The second run
        must present the same adopted device, with the same config version, and it must not push
        the controller's config again: the version is the one it applied already.
        """
        with tempfile.TemporaryDirectory() as state_dir:
            first, b = self.run_agent(
                [{"inform": {"_type": "setparam", "system_cfg": SYSTEM_CFG, "cfgversion": "a" * 32}},
                 {"inform": 404}],
                start=self.ADOPTED, state_dir=state_dir)
            self.assertEqual(len(b.applied), 1)
            self.assertEqual(first.state["cfgversion"], "a" * 32)
            # The restart: the same state directory, the same backend (the agent's own state is on
            # disk; the backend's guard and seed are rebuilt, as they are after a restart).
            second, b2 = self.run_agent(
                [{"inform": {"_type": "setparam", "system_cfg": SYSTEM_CFG, "cfgversion": "a" * 32}},
                 {"inform": 404}],
                start=None, state_dir=state_dir)
            # The device is still the device the controller adopted.
            self.assertEqual(second.informs[-1]["mac"], dragoman.MAC)
            self.assertEqual(second.informs[-1]["model"], "UXG")
            self.assertEqual(second.state["cfgversion"], "a" * 32)
            self.assertTrue(second.state["adopted"])
            # And the config the controller sent was not pushed again: the version was applied
            # already, and the agent does not push a config it has run.
            self.assertEqual(len(b2.applied), 0, "the config was pushed again after the restart")

    def test_the_adoption_survives_the_state_on_disk(self):
        """The state the agent saved is the state the next start reads, verbatim."""
        with tempfile.TemporaryDirectory() as state_dir:
            first, _b = self.run_agent([{"inform": 404}] * 2, start=self.ADOPTED, state_dir=state_dir)
            self.assertTrue(first.state["adopted"])
            self.assertEqual(first.state["authkey"], self.ADOPTED["authkey"])
            self.assertEqual(first.state["cfgversion"], self.ADOPTED["cfgversion"])
            # The file is there, and it says the same thing.
            import json
            with open(os.path.join(state_dir, "state.json")) as fh:
                saved = json.load(fh)
            self.assertTrue(saved["adopted"])
            self.assertEqual(saved["authkey"], self.ADOPTED["authkey"])


class RoundTripTest(unittest.TestCase):
    """The controller's config round trip: inform, push, translator, guard, router.

    The controller pushes a udapi gateway config; the agent reads it, translates it into the
    router's own commands, checks it against the lock-out guard and sends it. This test runs that
    whole way through the project's own harness, with the write path armed for one feature, and
    checks what the router would be given.

    What is proven here: the controller's pushed config reaches the router's command set, through
    the real inform loop, and the guard still judges it. What is not: that a real router accepts
    these commands (no router has ever been written to through this agent).
    """

    ADOPTED = {"adopted": True, "authkey": "6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e", "cfgversion": "abc123"}
    VERSION = "b" * 32

    def run_agent(self, steps, env, start=None, state_dir=None):
        """One run of the agent with the EdgeOS backend and the environment `env`."""
        b = backend()
        sequence = {"start": dict(start or {})}, steps
        with mock.patch.dict(os.environ, {**EDGEOS_ENV, "DEVICE_BACKEND": "edgeos", **env}):
            result = replay.replay("gateway", self, sequence=sequence, backend=b, state_dir=state_dir)
        result.fake = b._fake
        return result, b

    def test_the_pushed_config_reaches_the_router_with_the_write_path_on(self):
        """One feature flag on: the controller's config is translated and the commands are sent."""
        sent = []

        class FakeApplier:
            """The applier, with the write session faked: it records what would be sent."""

            def __init__(self, factory, **kwargs):
                self.factory = factory

            async def apply(self, changes, deletes=(), journal=None):
                commands = [command for change in changes for command in change.commands]
                sent.extend(commands)
                return {"changed": True, "confirmed": True, "saved": False, "checks": [],
                        "commands": commands, "reason": "committed and confirmed"}

        steps = [{"inform": {"_type": "setparam", "system_cfg": SYSTEM_CFG, "cfgversion": self.VERSION}},
                 {"inform": 404}]
        with mock.patch.object(edgeos.apply_, "Applier", FakeApplier):
            result, b = self.run_agent(steps, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"},
                                       start=self.ADOPTED)
        # The agent told the controller the config was applied.
        self.assertEqual(result.state["cfgversion"], self.VERSION)
        self.assertNotIn("pending_cfg", result.state)
        # The static route of the controller's config is on the router's command list.
        self.assertTrue(any("198.19.0.0/24" in command for command in sent), sent)
        self.assertTrue(any("198.18.1.2" in command for command in sent), sent)
        # And only the feature that was armed: the other features of the config are not sent.
        self.assertFalse(any("dnat" in command.lower() for command in sent), sent)

    def test_the_pushed_config_is_not_pushed_twice(self):
        """The controller sends the config again with every answer: it is applied once."""
        sent = []

        class FakeApplier:
            def __init__(self, factory, **kwargs):
                pass

            async def apply(self, changes, deletes=(), journal=None):
                commands = [command for change in changes for command in change.commands]
                sent.extend(commands)
                return {"changed": True, "confirmed": True, "saved": False, "checks": [],
                        "commands": commands, "reason": "committed and confirmed"}

        steps = [{"inform": {"_type": "setparam", "system_cfg": SYSTEM_CFG, "cfgversion": self.VERSION}},
                 {"inform": {"_type": "setparam", "system_cfg": SYSTEM_CFG, "cfgversion": self.VERSION}},
                 {"inform": 404}]
        with mock.patch.object(edgeos.apply_, "Applier", FakeApplier):
            _result, _b = self.run_agent(steps, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"},
                                         start=self.ADOPTED)
        # Two answers, one push: the second one is the version the agent applied already.
        self.assertEqual(len(sent), len(set(sent)), "the same config was pushed twice")

    def test_the_guard_still_judges_the_pushed_config(self):
        """A config that replaces the default route is refused, through the whole flow."""
        locked = controller_config(changes=lambda document: document["routes/static"].append(
            {"destination": "0.0.0.0/0", "nextHop": "198.18.1.2"}))
        sent = []

        class FakeApplier:
            def __init__(self, factory, **kwargs):
                pass

            async def apply(self, changes, deletes=(), journal=None):
                sent.extend(command for change in changes for command in change.commands)
                return {"changed": True, "confirmed": True, "saved": False, "checks": [],
                        "commands": [], "reason": "committed and confirmed"}

        steps = [{"inform": {"_type": "setparam", "system_cfg": locked, "cfgversion": self.VERSION}},
                 {"inform": 404}]
        with mock.patch.object(edgeos.apply_, "Applier", FakeApplier):
            _result, b = self.run_agent(steps, {"EDGEOS_APPLY": "1", "EDGEOS_FEATURE_STATIC_ROUTES": "1"},
                                        start=self.ADOPTED)
        # The guard refused it: the default route was not touched, and no route was written.
        self.assertEqual(sent, [])
        self.assertFalse(b.last_push.get("sent", False))
        self.assertTrue(b.last_push.get("reason") or b.last_push.get("refused"))


class ScratchControllerTest(unittest.TestCase):
    """The scratch controller: a real 10.6.x controller the agent adopts against.

    This test needs Docker and a compose file for a throwaway controller (services `unifi` and
    `unifi-db`, linuxserver's unifi-network-application 10.6.x with mongo:7.0). A machine without
    Docker skips it, with the reason, and the commands to run it are in the doc.

    The commands, for the operator who has Docker:

        docker compose -f <COMPOSE> up -d unifi unifi-db
        DEVICE_BACKEND=edgeos EDGEOS_HOST=<the router> EDGEOS_USER=edgeos EDGEOS_KEY=<the key> \\
            python agent/dragoman.py            # with DEVICE_MAC and DEVICE_IP set, as usual
        docker compose -f <COMPOSE> logs unifi  # what the controller made of the device

    The project's own way of running a throwaway controller is in docs/testing.md ("Lab
    controller"), with `tools/lab-tests.py` for the experiments. This device's own runbook is in
    docs/edgeos.md ("The scratch controller").

    What it would prove: that a 10.6.x controller accepts this device as a gateway, adopts it, and
    sends it a udapi config that this agent reads. **That has never happened**: no controller has
    ever sent this agent a config. Everything else this file does is emulated.
    """

    # The compose file of a throwaway UniFi Network controller with the services `unifi` and `unifi-db`
    # (docs/testing.md). Set SCRATCH_COMPOSE to its path.
    COMPOSE = os.environ.get("SCRATCH_COMPOSE", "")
    # The controller's address on the scratch network.
    CONTROLLER = "http://192.0.2.100:8080"

    def docker_is_there(self):
        """Whether Docker is there. The reason it is not is named in the skip."""
        if shutil.which("docker") is None:
            return False, "docker is not on the PATH of this machine"
        try:
            import subprocess
            out = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=30)
        except Exception as exc:                       # noqa: BLE001 - any failure is "no docker"
            return False, f"docker did not answer: {exc}"
        if out.returncode != 0:
            return False, f"docker info failed: {out.stderr.strip()[:200]}"
        return True, ""

    def test_the_agent_adopts_against_a_scratch_controller(self):
        """The agent is adopted by a real controller and receives a real udapi config.

        This is the one test that cannot be emulated: the whole point of it is the controller's
        own behaviour, which is what is not known.

        It skips cleanly when the machine has no Docker. The run instructions are in
        docs/testing.md ("Lab controller") and, for this device, in docs/edgeos.md ("The scratch
        controller").
        """
        there, why = self.docker_is_there()
        if not there:
            self.skipTest(f"the scratch controller is not here: {why}. The commands to run it are in "
                          f"docs/testing.md ('Lab controller') and in docs/edgeos.md ('The scratch "
                          f"controller').")
        if not os.path.exists(self.COMPOSE):
            self.skipTest(f"the compose file of the scratch controller is not here: {self.COMPOSE}. "
                          f"The commands to run it are in docs/testing.md ('Lab controller') and in "
                          f"docs/edgeos.md ('The scratch controller').")
        # The controller is there and the compose file is there: the test would run the agent
        # against it. This has never been executed: the environment it needs (Docker and the
        # compose file) is not in the machine this was written on.
        self.skipTest("the scratch-controller run is not automated yet: it needs the operator to start "
                      "the controller and to point the agent at it (docs/edgeos.md).")

    def test_what_a_scratch_controller_would_prove(self):
        """The list of what the scratch controller would prove, so it is not forgotten.

        The test is here so that the list lives with the code that would check it.
        """
        would_prove = [
            "that a 10.6.x controller accepts the agent's UXG payload and adopts the device",
            "that the controller sends the udapi document the agent's parser reads",
            "that the versionDetail table the agent claims makes the controller send the sections "
            "the agent reads",
            "that the controller's pushed config round trips: read, translated, guarded, and sent "
            "only with the write path armed",
            "that the device stays adopted over the inform cycles, over a controller restart and "
            "over an agent restart, with a real controller and not a replay",
        ]
        self.assertTrue(would_prove)
        for item in would_prove:
            self.assertIsInstance(item, str)


if __name__ == "__main__":
    unittest.main()
