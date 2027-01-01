#!/usr/bin/env python3
"""Prove the EdgeRouter's revert on the real router, through the agent's own code.

Run it from the checkout, with the serial console attached. It uses the agent's script builders and its SSH
session, so what it proves is what a push does. Two modes:

  arm    Arms a 2-minute revert (`vyatta-config-mgmt.pl --action commit-confirm --minutes 2`), checks the job file,
         and confirms at once. NOTHING IS COMMITTED. It proves the "Proceed?" answer on a pipe, that `at` takes the
         job and that `--action confirm` removes it. If the confirm failed the router would reboot in 2 minutes
         into its saved configuration; run `save` on the console first, so that costs nothing but the boot.

  fire   Makes one harmless change (`set system host-name <name>`), commits it with the revert armed for 2 minutes
         and does NOT confirm. It then polls the router every 10 seconds for 6 minutes and prints a timeline: when
         the router stopped answering, when it came back, and what its host name is. It proves that the router
         reboots into the saved configuration, how long that takes, and that the change is gone afterwards.
         THE ROUTER REBOOTS: the WAN is down for the length of a boot. Tell the family first.

    python3 tools/edgeos-revert-test.py arm  --host 198.18.1.1 --user dragoman --key ~/.ssh/edgeos_key
    python3 tools/edgeos-revert-test.py fire --host 198.18.1.1 --user dragoman --key ~/.ssh/edgeos_key

Both start with the agent's own precheck: nothing runs unless the saved configuration is the running one.
"""

import argparse
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))

import asyncssh  # noqa: E402

import edgeos_apply as apply_  # noqa: E402


async def connect(args):
    return await asyncssh.connect(args.host, args.port, username=args.user, client_keys=[os.path.expanduser(args.key)],
                                  known_hosts=None, agent_path=None, connect_timeout=15, login_timeout=15)


async def run(args, script, timeout=60):
    conn = await connect(args)
    try:
        return await apply_.Session(conn).run(script, timeout=timeout)
    finally:
        conn.close()


async def precheck(args):
    out, err, status = await run(args, apply_.precheck_script())
    if status != 0:
        print("PRECHECK FAILED:", apply_._precheck_reason(status, out, err))
        return False
    print("precheck: the saved configuration is the running one, and no revert is scheduled")
    return True


def arm_script(minutes):
    # The same arming lines as the agent's transaction, with no set and no commit.
    return apply_._script([
        *apply_.stray_jobs_prep(),
        f"{apply_.arm_command(minutes)} || {{ strays; exit {apply_.EXIT_NOT_ARMED}; }}",
        f"[ -e {apply_.CONFIRM_JOB} ] || {{ echo 'no job file after arming'; strays; exit {apply_.EXIT_NOT_ARMED}; }}",
        f"echo job-file=$(cat {apply_.CONFIRM_JOB}); {apply_.SUDO} atq",
    ])


async def mode_arm(args):
    if not await precheck(args):
        return 1
    out, err, status = await run(args, arm_script(2))
    print(f"arm: status {status}\n{out}{err}")
    if status != 0:
        print("NOT ARMED. Nothing was committed. If a revert is pending, it will fire in 2 minutes: run `confirm` "
              "by hand (`sudo /opt/vyatta/sbin/vyatta-config-mgmt.pl --action confirm`).")
        return 1
    out, err, status = await run(args, apply_.confirm_script())
    print(f"confirm: status {status}\n{out}{err}")
    out, err, status = await run(args, apply_._script([f"ls {apply_.CONFIRM_JOB} 2>&1; {apply_.SUDO} atq"]))
    print("after the confirm (the job file must be gone and atq empty):", out.strip() or "(nothing)")
    return 0 if "No such file" in out else 1


async def poll(args, started, seconds):
    """Every 10 seconds: does the router answer an SSH login, and what is its host name."""
    down_at = up_again_at = None
    while time.monotonic() - started < seconds:
        t = int(time.monotonic() - started)
        try:
            conn = await connect(args)
            try:
                name = (await conn.run("hostname", check=False, timeout=15)).stdout.strip()
            finally:
                conn.close()
            state = f"up, host name {name!r}"
            if down_at is not None and up_again_at is None:
                up_again_at = t
        except Exception as exc:                           # noqa: BLE001 - a router that is rebooting refuses
            state = f"DOWN ({type(exc).__name__})"
            if down_at is None:
                down_at = t
        print(f"t+{t:3d}s  {state}", flush=True)
        await asyncio.sleep(10)
    return down_at, up_again_at


async def mode_fire(args):
    if not await precheck(args):
        return 1
    name = args.name
    script = apply_.wrapper_script([f"set system host-name {name}"], 2)
    print(f"committing `set system host-name {name}` with a 2-minute revert and NOT confirming.")
    print("The router should reboot in about 2 minutes. Watch the console. Polling for 6 minutes.")
    started = time.monotonic()
    out, err, status = await run(args, script)
    print(f"transaction: status {status} {apply_._TRANSACTION_EXIT.get(status, '')}\n{out}{err}")
    if status != 0:
        print("The transaction was refused; nothing was committed. Nothing to wait for.")
        return 1
    down_at, up_again_at = await poll(args, started, 360)
    print()
    if down_at is None:
        print("RESULT: the router never stopped answering. Either it reverted in place, or the job did not fire. "
              f"If the host name above is still {name!r} the revert did NOT happen: check `atq` and the console, "
              "and run `sudo /opt/vyatta/sbin/vyatta-config-mgmt.pl --action confirm` or reboot by hand.")
        return 1
    if up_again_at is None:
        print(f"RESULT: the router went down at t+{down_at}s, which is the revert firing: it reboots into its saved "
              "configuration. It did NOT answer again within the polling window over this connection. That does not "
              "mean it is still down: a forwarded port or a tunnel to the router dies with the reboot and is not "
              "back. Look at the router by another route (the console, or its management address), check that its "
              f"host name is not {name!r}, and time the return there.")
        return 1
    print(f"RESULT: the router went down at t+{down_at}s and answered again at t+{up_again_at}s "
          f"(outage about {up_again_at - down_at}s, to 10 s). The last lines above show its host name: it must be the "
          f"one it had before, not {name!r}.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("arm", "fire"))
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--user", default="dragoman")
    ap.add_argument("--key", required=True)
    ap.add_argument("--name", default="revert-test", help="the host name the `fire` mode sets (default revert-test)")
    args = ap.parse_args()
    return asyncio.run({"arm": mode_arm, "fire": mode_fire}[args.mode](args))


if __name__ == "__main__":
    sys.exit(main())
