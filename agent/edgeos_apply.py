"""The atomic apply: precheck, arm the revert, commit, verify, confirm.

This is the write path, and it is the only place in the EdgeOS backend that can change the router. It
is written for the one device the operator has: the EdgeRouter Lite is the network's only router and its WAN
edge, so a change that takes the management access away takes the whole network offline and cannot be
fixed from outside (the WAN is assumed unreachable).

**What the router's revert is** (read off an EdgeOS 3.0.1 router, `/opt/vyatta/sbin/vyatta-config-mgmt.pl`): the
configuration wrapper has no `commit-confirm`; the CLI's one is `vyatta-config-mgmt.pl --action commit-confirm`,
which copies the SAVED boot config aside and schedules an `at` job that writes it back and REBOOTS the router
unless `--action confirm` removes the job first. So the revert is a reboot into the saved configuration, and a push
starts only when the saved configuration is the running one.

**The shape of it.**

    sg vyattacfg -c "bash -s" <<'EOS'
    cw begin
    cw set interfaces ethernet eth1 vif 20 address '198.18.2.2/25'
    ...
    echo y | script -qec "sudo -n vyatta-config-mgmt.pl --action commit-confirm --minutes 5" /dev/null   # arm
    cw commit                                                               # refused: take the timer off again
    cw end
    EOS

The revert is armed BEFORE the commit, so there is no moment in which the change is live and nothing would undo
it. The agent then checks that the router still works:

  1. **The management session.** A new SSH session to the router, over the management address, with
     the agent's own key. This is the check that matters most: if the change broke the management
     access, the router undoes the change by itself and the network comes back.
  2. **A ping of the WAN gateway.** The router pings the gateway its default route points at. This is
     the router's own way out; a change that broke it shows here.
  3. **A DNS lookup through the router.** The router asks its own resolver for a name. This is
     the check that the DNS forwarding still works.

All three must pass. If any of them fails, the agent sends nothing more: the router's own timer undoes
the change, and the push is reported as not confirmed. The agent never confirms a change it has not
earned.

**Only then**: the confirm (which removes the scheduled revert, and is only sent while it is still scheduled). The
agent does not save: an unsaved change does not survive a reboot, the operator saves it, and the next push is refused
until the saved configuration is the running one again.

**The details that matter.**

  * **`sg vyattacfg`.** The configuration is changed with `sg vyattacfg -c "bash -s"`, not as the
    agent's own user. The primary group must be `vyattacfg`, or the files the transaction writes belong
    to the wrong group and no other administrator can change them afterwards.
  * **The wrapper's commands.** `begin`, `set`, `delete`, `commit`, `end` (EdgeOS 3.0.1 has no `commit-confirm`,
    `confirm` or `compare` in it). Each `set` is guarded: `|| { cw end; exit 2; }`, so a failed step ends the
    transaction and the push stops there instead of committing half of it. Every other step that can fail is guarded
    the same way, with its own exit status (`EXIT_*`).
  * **The commands the session sends** (`exec_line`) are the scripts, `show version` (through the operational
    wrapper), `ping -c` and `host`. EdgeOS has no `nslookup`, and its operational wrapper refuses `ping`.

**What ran on a real router (2026-12-29):** the session, the `sg vyattacfg` script path, the three verification
commands and the precheck. **Not yet:** the arming, a commit and the revert itself (`tools/edgeos-revert-test.py`,
stage 1b of `docs/edgeos-rollout.md`).
"""

import asyncio
import logging
import re
import shlex
import time

import asyncssh

import edgeos_access as access_

log = logging.getLogger("dragoman.edgeos.apply")

# The wrapper the EdgeOS transaction is run with.
WRAPPER = "/opt/vyatta/sbin/vyatta-cfg-cmd-wrapper"
# The group the configuration files must belong to.
CONFIG_GROUP = "vyattacfg"
# The script that saves the configuration for a user who is not root.
SAVE_SCRIPT = "/opt/vyatta/sbin/vyatta-save-config.pl"
# The router's own commit-confirm. The cfg-cmd-wrapper has no `commit-confirm` and no `confirm` (read off the
# router, EdgeOS 3.0.1: begin end discard set delete deactivate activate show comment commit save load
# rule-rename move), so the timer is armed with this script, which is what the `commit-confirm` of the CLI runs.
# `--action commit-confirm` copies the SAVED boot config (/config/config.boot) aside and schedules an `at` job
# that writes it back and REBOOTS the router; `--action confirm` removes the job.
CONFIG_MGMT = "/opt/vyatta/sbin/vyatta-config-mgmt.pl"
# The file the pending job's number is kept in: it is there while a revert is scheduled.
CONFIRM_JOB = "/var/run/confirm.job"
# The saved configuration, and the operational command that prints the running one.
BOOT_CONFIG = "/config/config.boot"

# How long the router waits before it undoes the change on its own, in minutes. The agent confirms it
# well inside this window.
COMMIT_MINUTES = 5
# How long the agent waits for the router to answer after the commit, in seconds.
COMMIT_TIMEOUT = 60
# How long the agent waits for the verification, in seconds. The three checks together must fit inside
# the commit-confirm window, or the router undoes the change before the answer is in.
VERIFY_TIMEOUT = 120
# The name the DNS lookup asks for. It is not `localhost`: the router answers that from its own hosts file, so a
# lookup of it passes with the DNS forwarding broken. A name that is not local goes through the forwarder to the
# resolvers the router uses, which is what a change to the DNS or the WAN can break. `a.root-servers.net` is
# answered by every resolver, and EDGEOS_VERIFY_DNS_NAME names another for a network that cannot reach it.
DNS_PROBE = "a.root-servers.net"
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
    "ping -c 3 -W 2 <gateway>",
    "host -W 5 <name> 127.0.0.1",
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


class OutcomeUnknown(Exception):
    """The transaction was sent and the agent does not know how it ended.

    The connection was lost, or the router did not answer, while the script ran or while the confirm was sent: the
    commit may have happened, and the router may be waiting for its confirm or about to revert. It is not "nothing was
    committed", and the same push is not sent again until the router has settled (agent/edgeos_record.py, `Pending`).
    """


class NotConfirmed(Exception):
    """The change was committed but not confirmed, so the router will undo it by itself."""

    def __init__(self, reason, checks=None):
        super().__init__(reason)
        self.reason = reason
        self.checks = checks or []


# --- the command sets ---------------------------------------------------------------------------------------

def _script(lines):
    """A script for `sg vyattacfg -c "bash -s"`: the `cw` function, then the lines."""
    return "\n".join(["cw() { %s \"$@\"; }" % WRAPPER] + list(lines)) + "\n"


# Exit statuses of the scripts below. The agent reads them; a status that is not 0 is never a success.
EXIT_SET_REFUSED = 2        # the router refused a `set` or `delete`: nothing was committed
EXIT_NOT_ARMED = 3          # the revert timer could not be armed: nothing was committed
EXIT_COMMIT_REFUSED = 4     # the router refused the commit: the timer was taken off again
EXIT_PENDING = 5            # a revert is already scheduled: nothing was done
EXIT_NOT_SAVED = 6          # the saved configuration differs from the running one: nothing was done


def precheck_script():
    """The script that says whether a push may start. Nothing in it changes the router.

    The router's revert is a REBOOT INTO THE SAVED CONFIGURATION (`CONFIG_MGMT`), so a push is only safe to
    arm when the saved configuration IS the running one: otherwise the revert would also throw away whatever
    was changed and not saved before. It also refuses while another revert is scheduled.

    The two are compared as the router prints them, without the comments and the blank lines. The running side is
    read with `cli-shell-api showConfig` (see CLI_API): `show configuration` masks the secrets the file holds.
    """
    return _script([
        f"[ ! -e {CONFIRM_JOB} ] || {{ echo 'a revert is already scheduled on the router'; exit {EXIT_PENDING}; }}",
        "norm() { grep -v '^/\\*' | sed 's/[[:space:]]*$//' | grep -v '^$'; }",
        f"saved=$(norm < {BOOT_CONFIG}) || exit {EXIT_NOT_SAVED}",
        f"running=$({CLI_API} showConfig --show-active-only --show-show-defaults | norm) || exit {EXIT_NOT_SAVED}",
        '[ -n "$running" ] || { echo "the running configuration could not be read"; exit %d; }' % EXIT_NOT_SAVED,
        '[ "$saved" = "$running" ] || { echo "the saved configuration differs from the running one"; '
        f"exit {EXIT_NOT_SAVED}; }}",
        "echo ok",
    ])


def arm_command(minutes):
    """The command line that arms the router's revert (`--action commit-confirm`), answered and under a terminal.

    The script asks "Proceed? [yes]" through the controlling terminal, not through stdin: on an exec channel, which
    has none, it dies with "Cannot write to terminal: No such device or address ... line 370" (found on the real
    router 2026-12-30, so every push would have been refused as not armed). `script -qec` runs it under a
    pseudo-terminal (-e: and gives back its exit status), and `echo y |` is the answer; stdin is that pipe, so the
    script cannot read the rest of the transaction script from stdin either.
    """
    return f'echo y | script -qec "{SUDO} {CONFIG_MGMT} --action commit-confirm --minutes {minutes}" /dev/null'


def stray_jobs_prep():
    """Shell lines that define `strays`: remove the `at` jobs that were not there before the arm.

    The arm can schedule the router's reboot and still fail to write the job file (the failure found on the real
    router): a reboot is then scheduled that `--action confirm` cannot find. Whatever arm fails or leaves no job file
    takes the new jobs off again. Only jobs that are new since the snapshot are removed.
    """
    return [f"before=$({SUDO} atq | awk '{{print $1}}')",
            f"strays() {{ {SUDO} atq | awk '{{print $1}}' | grep -vxF \"$before\" | "
            f"while read j; do {SUDO} atrm \"$j\"; done; }}"]


def wrapper_script(commands, minutes=COMMIT_MINUTES):
    """The whole transaction as the shell script the router runs.

    The script is what `sg vyattacfg -c "bash -s"` reads. In order:

      1. `begin` opens the transaction, and every `set` and `delete` is guarded: if the router refuses one,
         the transaction is ended and the script exits with 2, so a half-applied change is never committed;
      2. the revert is ARMED (`CONFIG_MGMT --action commit-confirm`): the router will reboot into its saved
         configuration in `minutes` minutes unless the change is confirmed. It is armed BEFORE the commit, so
         there is no moment in which the change is live and nothing would undo it, and it is checked to be
         armed (the script answers "Another confirm is pending" with a status of 0 when it did not arm);
      3. `commit`; a refused commit takes the timer off again and exits with 4;
      4. `end`.

    The scripts exit status is its last command's, so every step that can fail is guarded: without that a
    refused step followed by `cw end`, which succeeds, would be read as a success.
    """
    lines = ["cw begin || exit %d" % EXIT_SET_REFUSED]
    for command in commands:
        # The command is `set ...` or `delete ...`: the guard is the same for both.
        lines.append(f"cw {command} || {{ cw end; exit {EXIT_SET_REFUSED}; }}")
    lines.append(f"[ ! -e {CONFIRM_JOB} ] || {{ cw end; exit {EXIT_PENDING}; }}")
    lines.extend(stray_jobs_prep())
    lines.append(f"{arm_command(minutes)} >/dev/null || {{ strays; cw end; exit {EXIT_NOT_ARMED}; }}")
    lines.append(f"[ -e {CONFIRM_JOB} ] || {{ strays; cw end; exit {EXIT_NOT_ARMED}; }}")
    lines.append(f"cw commit || {{ {SUDO} {CONFIG_MGMT} --action confirm; cw end; exit {EXIT_COMMIT_REFUSED}; }}")
    lines.append("cw end")
    return _script(lines)


def confirm_script():
    """The script that confirms the committed change: the router's scheduled revert is removed.

    It confirms only a revert that is still scheduled: `--action confirm` answers "No confirm pending" with a
    status of 0 when the job has already run, which would read as a confirmed change on a router that is
    rebooting into its saved configuration. The job file is checked before and after.
    """
    return _script([
        f"[ -e {CONFIRM_JOB} ] || {{ echo 'no revert is scheduled: it has already run'; exit {EXIT_NOT_ARMED}; }}",
        f"{SUDO} {CONFIG_MGMT} --action confirm || exit {EXIT_NOT_ARMED}",
        f"[ ! -e {CONFIRM_JOB} ] || {{ echo 'the revert is still scheduled'; exit {EXIT_NOT_ARMED}; }}",
    ])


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
            parts.append(f"{shlex.quote(str(step[0]))} {shlex.quote(str(step[1]))}")
        else:
            parts.append(shlex.quote(str(step)))
    return "delete " + " ".join(parts)


# --- the session ---------------------------------------------------------------------------------------------

# The operational-mode wrapper: `show` and `ping` are its commands, not the shell's.
OP_WRAPPER = "/opt/vyatta/bin/vyatta-op-cmd-wrapper"
# The router's own configuration reader. `show configuration` hides the SSH keys and the password hashes behind
# asterisks (even for an admin), so it can never equal the saved file; `showConfig --show-active-only` prints the
# running configuration as it is, and `--show-show-defaults` adds the nodes the file holds and `show` leaves out
# (`protocol-version v2`). Read on the real router (2026-12-30): with both, the saved file and the running
# configuration are identical, line for line.
CLI_API = "/bin/cli-shell-api"
# The router's script runs as ROOT, the way the CLI's own `commit-confirm` runs it (found on the real router
# 2026-12-30): as an ordinary user it schedules the `at` job and then dies writing /var/run/confirm.job (/var/run is
# root's) and opening the root-owned /config/archive/config.boot-rollback, which leaves a reboot scheduled that
# `--action confirm` cannot find. The scheduled revert is a root job too (`sudo sg vyattacfg ...`), so the login
# needs passwordless sudo: the agent's login on the router has it (`NOPASSWD: ALL`; the narrowest grant that works is this one
# script and `atq`/`atrm`, see docs/edgeos.md).
SUDO = "sudo -n"
# The shell the transaction script is fed to, as the group the configuration files must belong to.
SCRIPT_SHELL = f'sg {CONFIG_GROUP} -c "bash -s"'


def exec_line(command):
    """What the router is asked to run for one command of the apply step: (the command line, its stdin).

    The apply step builds three kinds of command and nothing else:

      * the transaction and confirm scripts (`wrapper_script`, `confirm_script`), which start with the `cw`
        function and are fed to `sg vyattacfg -c "bash -s"` on stdin;
      * `show version`, an operational-mode command, which goes through the operational wrapper;
      * `ping` and `host`, which are ordinary programs (checked on EdgeOS 3.0.1: the operational wrapper
        answers `ping` with "Invalid command", and `nslookup` is not installed, `host` is).

    Anything else is refused: this session can change the router, so it only sends what the apply step builds.
    """
    if command.startswith("cw() {"):
        return SCRIPT_SHELL, command
    word = command.split(" ", 1)[0]
    if word == "show":
        return f"{OP_WRAPPER} {command}", None
    if word in ("ping", "host"):
        return command, None
    raise ValueError(f"not a command the apply step builds: {command[:40]!r}")


class Session:
    """The SSH login of the write path.

    The session is separate from the read session of agent/edgeos.py: the read session's command
    allow-list has no write command on it at all, and a write must never be sent through it.

    `run` runs one command of the apply step over an exec channel (see `exec_line`) and gives back
    (stdout, stderr, exit status). `group` is the primary group the transaction needs: `vyattacfg`, or the
    files the transaction writes belong to the wrong group.
    """

    def __init__(self, conn, group=None):
        self.conn = conn
        self.group = group

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def run(self, command, timeout=COMMIT_TIMEOUT):
        line, stdin = exec_line(command)
        out = await self.conn.run(line, input=stdin, check=False, timeout=timeout, encoding="utf-8", errors="replace")
        return out.stdout or "", out.stderr or "", out.exit_status


# --- the apply steps -----------------------------------------------------------------------------------------

_TRANSACTION_EXIT = {
    EXIT_SET_REFUSED: "a set or delete was refused; nothing was committed",
    EXIT_NOT_ARMED: "the revert could not be armed; nothing was committed",
    EXIT_COMMIT_REFUSED: "the commit was refused; the revert was taken off again",
    EXIT_PENDING: "a revert is already scheduled; nothing was done",
}


def _precheck_reason(status, out, err):
    """Why the precheck said no, in words for the log."""
    if status == EXIT_PENDING:
        return ("a revert is already scheduled on the router (/var/run/confirm.job): a push is not started over "
                "it. Confirm it or let it run first.")
    if status == EXIT_NOT_SAVED:
        return ("the router's saved configuration is not its running configuration, and the router's revert is a "
                "reboot into the SAVED one, which would throw the difference away: save the running configuration "
                "(`save` in configure mode, on the console) and try again. " + (out or err or "").strip()[:200])
    return f"the precheck failed (status {status}): {(err or out or '').strip()[:200]}"


class Applier:
    """Applies a set of changes to the router, atomically.

    The applier is the piece that knows the order: change, commit-confirm, verify, confirm, save. It
    holds the session factory, so the tests can give it a fake and the real code path is the same.
    """

    def __init__(self, session_factory, minutes=COMMIT_MINUTES, gateway=None, override=False,
                 tries=VERIFY_TRIES, wait=VERIFY_WAIT, dns_name=DNS_PROBE):
        # `session_factory` gives a new Session: a callable that returns an async context manager.
        self.session_factory = session_factory
        self.minutes = minutes
        # The gateway the WAN ping goes to. It is the router's default route's next hop.
        self.gateway = gateway
        self.override = override
        # How many times the verification is tried, and how long it waits between two tries.
        self.tries = tries
        self.wait = wait
        # The name the DNS check looks up. It goes into a shell command, so it must be a plain host name.
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", dns_name or ""):
            raise ValueError(f"the name for the DNS check is not a host name: {dns_name!r}")
        self.dns_name = dns_name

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
                    out, err, status = await session.run(f"ping -c 3 -W 2 {self.gateway}", timeout=30)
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
                out, err, status = await session.run(f"host -W 5 {self.dns_name} 127.0.0.1", timeout=30)
                # `host` exits 0 for an NXDOMAIN too: the answer is what counts ("localhost. has IPv4 address ...").
                ok = status == 0 and bool(re.search(r"has (IPv4 |IPv6 )?address", out or ""))
                checks.append({"check": "dns_lookup", "ok": ok,
                               "detail": f"the router resolves {self.dns_name}" if ok
                               else f"the router did not resolve {self.dns_name}"})
        except Exception as exc:
            checks.append({"check": "dns_lookup", "ok": False,
                           "detail": f"the lookup could not be run: {exc or type(exc).__name__}"})
        return checks

    async def apply(self, changes, deletes=(), journal=None):
        """The whole apply: the change, the commit-confirm, the verification, the confirm and the save.

        `changes` is the list of the translator's Change objects and `deletes` the list of the paths to
        delete (the agent's own objects that are no longer wanted). `journal` writes the push down before it is sent
        (`begin(commands, minutes)`, False when it cannot) and off again when the script says nothing was committed
        (`settle()`); a push whose answer was lost stays written down (OutcomeUnknown).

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
            # Two hops dropped together are two deletes of one route: the second would delete what is already gone,
            # and the router refuses that. Each delete is sent once.
            if delete_command(path) not in commands:
                commands.append(delete_command(path))
        # The write allow-list is enforced on what is sent: every line must be a `set` or `delete` of a part of the
        # configuration the agent may touch (agent/edgeos_access.py, WRITE_PATHS), whatever built it.
        outside = [command for command in commands if not access_.command_writable(command)]
        if outside:
            raise ApplyRefused(f"{len(outside)} command(s) are not on the write allow-list, so nothing was sent: "
                               f"{outside[0][:120]!r}")
        # Nothing is armed before the router says it is safe to: no revert pending, and the saved configuration
        # is the running one (the revert is a reboot into the saved configuration).
        try:
            async with self.session_factory() as session:
                out, err, status = await self._run_script(session, precheck_script())
        except Exception as exc:
            raise ApplyRefused(f"the router could not be checked before the push: {exc or type(exc).__name__}") from None
        if status != 0:
            raise ApplyRefused(_precheck_reason(status, out, err))
        # The same checks, before anything is armed. A router whose WAN gateway does not answer, or whose resolver does
        # not, would fail them after the change too, so the change would never be confirmed: the router would reboot
        # into its saved configuration, and a retry would do it again. The checks that cannot pass now cannot tell
        # the change from the state the router is in, so nothing is armed.
        try:
            before = await self._verify(self.session_factory)
        except Exception as exc:
            raise ApplyRefused(f"the checks could not be run before the push: {exc or type(exc).__name__}") from None
        failing = [check for check in before if check["ok"] is False]
        if failing:
            raise ApplyRefused("the checks that confirm a push do not pass before it, so nothing was armed and nothing "
                               "was sent (the router would be reverted by its own timer): "
                               + "; ".join(check["detail"] for check in failing))
        script = wrapper_script(commands, self.minutes)
        log.info("edgeos: %d command(s) in one armed commit, the router reverts in %d minutes unless confirmed",
                 len(commands), self.minutes)
        # The push is written down BEFORE it is sent: a connection that is lost while the script runs can come after the
        # commit, and then the agent has to know a push is out there. It is written off again when the script says it
        # stopped before the commit, and by the caller when the push is confirmed or has been reverted.
        if journal is not None and not journal.begin(commands, self.minutes):
            raise ApplyRefused("the push could not be written down before it was sent, so it was not sent")
        started = _now()
        try:
            session_cm = self.session_factory()
            session = await session_cm.__aenter__()
        except Exception as exc:
            # The login did not open: nothing was sent.
            if journal is not None:
                journal.settle()
            raise ApplyRefused(f"the transaction could not be started: {exc or type(exc).__name__}") from None
        try:
            out, err, status = await self._run_script(session, script)
        except Exception as exc:
            # Sent, and no answer: the script may have committed. This is not "nothing was committed".
            raise OutcomeUnknown(f"the transaction was sent and the connection failed before the answer "
                                 f"({exc or type(exc).__name__}): the router may have committed it") from None
        finally:
            try:
                await session_cm.__aexit__(None, None, None)
            except Exception:                       # noqa: BLE001 - closing a lost connection
                pass
        if status != 0:
            if status not in _TRANSACTION_EXIT:
                # Not a status the script gives: the shell or the connection ended it, and how far it got is not known.
                raise OutcomeUnknown(f"the transaction ended with status {status}, which the script does not give: "
                                     f"the router may have committed it ({(err or out or '').strip()[:200]})")
            # The transaction was ended by the guard in the script: nothing was committed (a refused commit took the
            # timer off again).
            if journal is not None:
                journal.settle()
            raise ApplyRefused(f"the router refused the change ({_TRANSACTION_EXIT[status]}): "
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
            # The confirm may have arrived: the router has the change and the agent was not told, or it has not and
            # reverts. Which one is only known when the router has settled.
            raise OutcomeUnknown(f"the change was committed and the confirm may or may not have arrived "
                                 f"({exc or type(exc).__name__}): the router keeps the change if it did, and goes "
                                 f"back to the configuration it had in {self.minutes} minutes if it did not") from None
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
