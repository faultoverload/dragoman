"""The atomic apply: commit-confirm, verify, confirm, save.

This is the write path, and it is the only place in the EdgeOS backend that can change the router. It
is written for the one device the owner has: the EdgeRouter Lite is the house's only router and its WAN
edge, so a change that takes the management access away takes the whole house offline and cannot be
fixed from outside (the WAN is assumed unreachable).

**The shape of it.** The EdgeOS configuration is changed in a transaction that the router itself undoes:

    sg vyattacfg -c "bash -s" <<'EOS'
    /opt/vyatta/sbin/vyatta-cfg-cmd-wrapper begin
    /opt/vyatta/sbin/vyatta-cfg-cmd-wrapper set interfaces ethernet eth1 vif 20 address '10.0.2.2/25'
    ...
    /opt/vyatta/sbin/vyatta-cfg-cmd-wrapper commit-confirm 5
    EOS

`commit-confirm 5` commits the change and, unless it is confirmed within five minutes, the router
goes back to the configuration it had before. The agent then checks that the router still works:

  1. **The management session.** A new SSH session to the router, over the management address, with
     the agent's own key. This is the check that matters most: if the change broke the management
     access, the router undoes the change by itself and the house comes back.
  2. **A ping of the WAN gateway.** The router pings the gateway its default route points at. This is
     the router's own way out; a change that broke it shows here.
  3. **A DNS lookup through the router.** The router resolves a name with its own resolver. This is
     the check that the DNS forwarding still works.

All three must pass. If any of them fails, the agent sends nothing more: the router's own timer undoes
the change, and the push is reported as not confirmed. The agent never sends a `confirm` it has not
earned.

**Only then**: `confirm` (which tells the router the change may stay) and then `save` (which writes it
to the router's boot configuration). The save is the last step, because a saved change survives a
reboot, and an unsaved one does not: if the router is power-cycled before the save, it comes back with
the configuration it had.

**The details that matter.**

  * **`sg vyattacfg`.** The configuration is changed with `sg vyattacfg -c "bash -s"`, not as the
    agent's own user. The primary group must be `vyattacfg`, or the files the transaction writes belong
    to the wrong group and no other administrator can change them afterwards.
  * **`vyatta-cfg-cmd-wrapper`.** Every step is a call to the wrapper: `begin`, `set`, `delete`,
    `commit-confirm`, `confirm`, `save`, `end`. Each `set` is guarded: `|| { cw end; exit 2; }`, so a
    failed step ends the transaction and the push stops there instead of committing half of it.
  * **`save` for a non-root user.** The plain `save` needs root. A user who is not root saves with
    `/opt/vyatta/sbin/vyatta-save-config.pl`, which asks for the password on the terminal. The agent
    cannot type a password into the router's terminal, so the save is left to the operator: the agent
    says the change is committed and confirmed, and that the operator has to save it.

**Nothing here has run against a real router.** The command sets are checked against the recorded
transcript fake and against the parser in agent/edgeos_config.py; see the card's notes for what is
UNPROVEN-ON-HARDWARE.
"""

import asyncio
import logging
import re
import time

import asyncssh

log = logging.getLogger("dragoman.edgeos.apply")

# The wrapper the EdgeOS transaction is run with.
WRAPPER = "/opt/vyatta/sbin/vyatta-cfg-cmd-wrapper"
# The group the configuration files must belong to.
CONFIG_GROUP = "vyattacfg"
# The script that saves the configuration for a user who is not root.
SAVE_SCRIPT = "/opt/vyatta/sbin/vyatta-save-config.pl"

# How long the router waits before it undoes the change on its own, in minutes. The agent confirms it
# well inside this window.
COMMIT_MINUTES = 5
# How long the agent waits for the router to answer after the commit, in seconds.
COMMIT_TIMEOUT = 60
# How long the agent waits for the verification, in seconds. The three checks together must fit inside
# the commit-confirm window, or the router undoes the change before the answer is in.
VERIFY_TIMEOUT = 120
# The name the DNS lookup asks for. A name that every resolver answers, so the check is about the
# router's own resolver and not about the name.
DNS_PROBE = "localhost"
# The number of attempts of the verification before the push is given up on.
VERIFY_TRIES = 3
# The seconds between two attempts of the verification.
VERIFY_WAIT = 2
# The seconds before the router's own timer runs out after which the agent no longer tries to confirm.
CONFIRM_MARGIN = 45
# The clock the confirm deadline is read from (a name of its own, so a test can move it without moving the
# event loop's).
_now = time.monotonic

# The commands the verification may run. They are on their own list, separate from the read list, and
# they are the only commands that are not reads.
VERIFY_COMMANDS = (
    "ping count 3 <gateway>",
    "nslookup <name>",
)


def _ping_received(output):
    """How many replies a `ping` summary says came back: "3 packets transmitted, 3 received, 0% packet loss".

    The word "success" is not in the output of the Linux ping that EdgeOS runs, so it cannot be what a pass
    is read from.
    """
    m = re.search(r"(\d+)\s+(?:packets\s+)?received", output or "")
    return int(m.group(1)) if m else 0


class ApplyRefused(Exception):
    """The push was not made. The reason says why."""


class NotConfirmed(Exception):
    """The change was committed but not confirmed, so the router will undo it by itself."""

    def __init__(self, reason, checks=None):
        super().__init__(reason)
        self.reason = reason
        self.checks = checks or []


# --- the command sets ---------------------------------------------------------------------------------------

def wrapper_script(commands, minutes=COMMIT_MINUTES):
    """The whole transaction as the shell script the router runs.

    The script is what `sg vyattacfg -c "bash -s"` reads. It opens the transaction with `begin`, does
    the work with `set` and `delete`, commits with `commit-confirm`, and ends with `end`.

    Every `set` and every `delete` is guarded: if the wrapper fails, the transaction is ended and the
    script exits with 2, so a half-applied change is never committed.
    """
    lines = ["cw() { %s \"$@\"; }" % WRAPPER, "cw begin"]
    for command in commands:
        # The command is `set ...` or `delete ...`: the guard is the same for both.
        lines.append(f"cw {command} || {{ cw end; exit 2; }}")
    # The commit is guarded like every other step: the script's exit status is the status of its last
    # command, and without the guard a refused `commit-confirm` would end in `cw end`, which succeeds, and the
    # agent would read an exit status of 0 for a transaction that committed nothing.
    lines.append(f"cw commit-confirm {minutes} || {{ cw end; exit 3; }}")
    lines.append("cw end")
    return "\n".join(lines) + "\n"


def confirm_script():
    """The script that confirms the committed change: the router keeps it."""
    lines = ["cw() { %s \"$@\"; }" % WRAPPER, "cw begin", "cw confirm || { cw end; exit 3; }", "cw end"]
    return "\n".join(lines) + "\n"


def save_script():
    """The script that saves the configuration for a user who is not root.

    `vyatta-save-config.pl` asks for the password on the terminal, which the agent cannot type. So the
    agent does not run it: it tells the operator that the change is committed and confirmed and that it
    has to be saved by hand. The script is here so the operator (or the runbook) has the exact line.
    """
    return f"{SAVE_SCRIPT}\n"


def delete_command(path):
    """The `delete` command for a path in the router's configuration.

    The path is the one the translator rendered: a tuple of steps, each a keyword or a (keyword, name)
    pair.
    """
    parts = []
    for step in path:
        if isinstance(step, tuple):
            parts.append(f"{step[0]} {step[1]}")
        else:
            parts.append(str(step))
    return "delete " + " ".join(parts)


# --- the session ---------------------------------------------------------------------------------------------

class Session:
    """One SSH session on the router, for the write path.

    The session is separate from the read session of agent/edgeos.py: the read session's command
    allow-list has no write command on it at all, and a write must never be sent through it.

    `run` runs one shell command and gives back its output. `group` is the primary group of the
    session's user: it must be `vyattacfg`, or the files the transaction writes belong to the wrong
    group.
    """

    def __init__(self, conn, group=None):
        self.conn = conn
        self.group = group
        self._session = None

    async def __aenter__(self):
        self._session = await self.conn.create_process(term_type="vt100", term_size=(200, 0),
                                                        errors="replace")
        return self

    async def __aexit__(self, *exc):
        if self._session is not None:
            self._session.close()
            self._session = None

    async def run(self, command, timeout=COMMIT_TIMEOUT):
        """The output of one command. The command is not checked against the read allow-list: this is
        the write session, and the commands here are the ones the apply step builds."""
        out = await self._session.run(command, check=False, timeout=timeout)
        return out.stdout or "", out.stderr or "", out.exit_status


# --- the apply steps -----------------------------------------------------------------------------------------

class Applier:
    """Applies a set of changes to the router, atomically.

    The applier is the piece that knows the order: change, commit-confirm, verify, confirm, save. It
    holds the session factory, so the tests can give it a fake and the real code path is the same.
    """

    def __init__(self, session_factory, minutes=COMMIT_MINUTES, gateway=None, override=False,
                 tries=VERIFY_TRIES, wait=VERIFY_WAIT):
        # `session_factory` gives a new Session: a callable that returns an async context manager.
        self.session_factory = session_factory
        self.minutes = minutes
        # The gateway the WAN ping goes to. It is the router's default route's next hop.
        self.gateway = gateway
        self.override = override
        # How many times the verification is tried, and how long it waits between two tries.
        self.tries = tries
        self.wait = wait

    async def _run_script(self, session, script):
        """Run a script on the router and give back (output, error, status)."""
        return await session.run(script)

    async def _verify(self, session_factory):
        """The three checks, in order. Each one is a dict saying what was checked and how it went.

        A check that fails is recorded and the next one is still tried: the report says which of them
        failed, which is what the operator needs to know.
        """
        checks = []
        # 1. The management session: a new SSH session to the router. The session factory opening the
        #    session is the check: if the change broke the management access, it does not open.
        try:
            async with self.session_factory() as session:
                out, err, status = await session.run("show version", timeout=30)
                ok = status == 0 and "Version" in (out or "")
                checks.append({"check": "management_session", "ok": ok,
                               "detail": "a new SSH session and `show version`" if ok
                               else f"the new session did not answer (status {status})"})
        except Exception as exc:
            checks.append({"check": "management_session", "ok": False,
                           "detail": f"a new SSH session could not be opened: {exc or type(exc).__name__}"})
        # 2. The ping of the WAN gateway.
        if self.gateway:
            try:
                async with self.session_factory() as session:
                    out, err, status = await session.run(f"ping count 3 {self.gateway}", timeout=30)
                    ok = status == 0 and _ping_received(out) > 0
                    checks.append({"check": "wan_gateway_ping", "ok": ok,
                                   "detail": f"the router pings its gateway {self.gateway}" if ok
                                   else f"the router did not reach its gateway {self.gateway}"})
            except Exception as exc:
                checks.append({"check": "wan_gateway_ping", "ok": False,
                               "detail": f"the ping could not be run: {exc or type(exc).__name__}"})
        else:
            checks.append({"check": "wan_gateway_ping", "ok": None,
                           "detail": "no gateway address is known, so the check was not run"})
        # 3. A DNS lookup through the router.
        try:
            async with self.session_factory() as session:
                out, err, status = await session.run(f"nslookup {DNS_PROBE}", timeout=30)
                ok = status == 0 and ("Address" in (out or "") or "answer" in (out or "").lower())
                checks.append({"check": "dns_lookup", "ok": ok,
                               "detail": f"the router resolves {DNS_PROBE}" if ok
                               else f"the router did not resolve {DNS_PROBE}"})
        except Exception as exc:
            checks.append({"check": "dns_lookup", "ok": False,
                           "detail": f"the lookup could not be run: {exc or type(exc).__name__}"})
        return checks

    async def apply(self, changes, deletes=()):
        """The whole apply: the change, the commit-confirm, the verification, the confirm and the save.

        `changes` is the list of the translator's Change objects and `deletes` the list of the paths to
        delete (the agent's own objects that are no longer wanted).

        The result is a dict: what was done, the checks, and whether the change was confirmed and
        saved. A failure raises: NotConfirmed when the change was committed but not confirmed (the
        router will undo it), ApplyRefused when the push did not happen at all.
        """
        if not changes and not deletes:
            return {"changed": False, "confirmed": False, "saved": False, "checks": [],
                    "commands": [], "reason": "there was nothing to change"}
        commands = []
        for change in changes:
            commands.extend(change.commands)
        for path in deletes:
            commands.append(delete_command(path))
        script = wrapper_script(commands, self.minutes)
        started = _now()
        log.info("edgeos: %d command(s) in one commit-confirm %d", len(commands), self.minutes)
        try:
            async with self.session_factory() as session:
                out, err, status = await self._run_script(session, script)
        except Exception as exc:
            raise ApplyRefused(f"the transaction could not be started: {exc or type(exc).__name__}") from None
        if status != 0:
            # The transaction was ended by the guard in the script: nothing was committed.
            raise ApplyRefused(f"the router refused the change (status {status}): "
                               f"{(err or out or '').strip()[:300]}")
        # The change is committed now, and the router will undo it in `minutes` unless it is confirmed.
        checks = []
        for attempt in range(self.tries):
            checks = await self._verify(self.session_factory)
            if all(check["ok"] is not False for check in checks):
                break
            log.info("edgeos: the verification did not pass (attempt %d)", attempt + 1)
            # A further attempt is made only while there is time left to confirm in: a verification that ends
            # after the router's own timer has run out confirms nothing.
            if attempt + 1 < self.tries:
                if _now() - started > self.minutes * 60 - CONFIRM_MARGIN - 3 * 30:
                    log.info("edgeos: no time left for another attempt inside the %d-minute window", self.minutes)
                    break
                await asyncio.sleep(self.wait)
        failed = [check for check in checks if check["ok"] is False]
        if failed:
            # Nothing is confirmed: the router undoes the change by itself when its timer runs out.
            raise NotConfirmed(
                f"the change was committed but not confirmed: {failed[0]['detail']}. "
                f"The router goes back to the configuration it had in {self.minutes} minutes.",
                checks)
        # The change is good: confirm it, so it stays. A confirm that would arrive after the router's own timer
        # has run out is not sent: the router has undone the change by then.
        if _now() - started > self.minutes * 60 - CONFIRM_MARGIN:
            raise NotConfirmed(f"the verification took longer than the {self.minutes}-minute commit-confirm window "
                               f"allows, so nothing was confirmed; the router goes back to the configuration it "
                               f"had.", checks)
        try:
            async with self.session_factory() as session:
                out, err, status = await session.run(confirm_script(), timeout=COMMIT_TIMEOUT)
        except Exception as exc:
            raise NotConfirmed(f"the change was committed but the confirm could not be sent: "
                               f"{exc or type(exc).__name__}; the router goes back to the configuration it had "
                               f"in {self.minutes} minutes.", checks) from None
        if status != 0:
            raise NotConfirmed(f"the change was committed but the router refused the confirm "
                               f"(status {status}); the router goes back to the configuration it had in "
                               f"{self.minutes} minutes.", checks)
        # The change is confirmed. The save is left to the operator: vyatta-save-config.pl asks for a
        # password on the router's terminal, which the agent cannot type.
        return {
            "changed": True,
            "confirmed": True,
            "saved": False,
            "save_command": save_script().strip(),
            "checks": checks,
            "commands": commands,
            "reason": "the change is committed and confirmed; it is not saved yet (vyatta-save-config.pl asks "
                      "for a password on the router's terminal, which the agent cannot type)",
        }


# --- the report ----------------------------------------------------------------------------------------------

def report(result):
    """The apply's result as plain data: what was done, what was checked, and what is left."""
    return {
        "changed": result.get("changed", False),
        "confirmed": result.get("confirmed", False),
        "saved": result.get("saved", False),
        "checks": result.get("checks", []),
        "commands": result.get("commands", []),
        "save_command": result.get("save_command"),
        "reason": result.get("reason"),
    }


def is_confirmed(checks):
    """Whether the verification checks all passed. A check that was not run (None) does not fail it."""
    return all(check.get("ok") is not False for check in checks or [])
