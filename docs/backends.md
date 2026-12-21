# Adding a backend

A backend is the part of the agent that knows one kind of switch: it reads the switch for the inform and turns the
controller's `system_cfg` into the switch's own configuration. The agent around it (inform, adoption, lifecycle,
capability claims, the heartbeat) is the same for every switch. Two exist: the simulated switch (`Ports` in
`agent/fakeswitch.py`, `FAKE_BACKEND=sim`) and the Catalyst (`agent/cisco.py`, `FAKE_BACKEND=cisco`,
`docs/cisco.md`). This page is the checklist for a third.

## The interface

`fakeswitch.main()` makes one backend object and calls it from the inform loop. Required:

| Member | Called | Returns |
|---|---|---|
| `features` | every inform | a set of `capabilities.FEATURES` names: what the backend really honours. The controller offers exactly these (`docs/protocol.md`, "Capabilities") |
| `limits` | every inform | `max_aggregate_sessions`, `max_mirror_sessions`, `max_vlan_count` |
| `tick()` | before every inform | nothing; time to refresh what changes |
| `table()` | every inform | the port table: one dict per UniFi port, fields as `Ports.table()` and `docs/protocol.md` |
| `system()` | every inform | overrides for `uptime`, `cpu`, `mem_total`, `mem_used`; `{}` keeps the made-up ones |
| `lldp()` | every inform | the LLDP neighbour table |
| `environment()` | every inform | top-level fields read for real (temperature, fans, power); a `None` value drops the field |
| `apply(system_cfg)` | each new config, and the saved one at start | `True` when the switch took it; `False` for refused lines, `None` for a push that broke off, `lifecycle.HELD` for a held first push. Only after `True` is the cfgversion reported |
| `command(reply)` | each `cmd` message | nothing (locate, power-cycle, counters: `docs/protocol.md`, "One-off messages") |

Optional (the loop looks each one up and does without it):

| Member | What |
|---|---|
| `adopted()` | a new adoption: forget anything kept from the earlier one |
| `adopt_guard(login, url)` | a reason to refuse an adoption, or `None`; `login` is `"factory"` or `"site"` (SSH `set-adopt`) or `"inform"`, `url` the inform URL it leaves the agent on |
| `reboot(reply)` | the controller's Restart; return True when the switch really restarts |
| `shell(process)` | an asyncssh process handler: the switch's CLI for `FAKE_CONSOLE=1` |
| `table_stale` | True while `table()` repeats an old read (byte rates then read as idle) |

Raise from `__init__` for a configuration the backend cannot run with; anything `apply()` raises is caught, logged
and reported to the controller as a failed config.

## Checklist

1. A module `agent/<name>.py` with the backend class, and feature modules `agent/<name>_*.py` as `cisco_*.py` are:
   pure translators from parsed `system_cfg` to the switch's commands, tested without hardware.
2. Selection in `fakeswitch.main()` by `FAKE_BACKEND`, imported there so the other backends never load it.
3. Its settings in `agent/settings.py`: a `Setting` per variable with `scope` the backend's name, required ones
   marked, secrets marked, the backend's name added to the `FAKE_BACKEND` choice; then `python3 tools/env-table.py`.
   `tests/test_settings.py` fails for a variable the code reads that is not there.
4. `features`: claim a feature only once the switch does it, removal included (setting it back to default in the
   controller must undo it on the switch). A feature the hardware cannot do in hardware is left out and documented,
   never claimed to make a control appear.
5. Drift: if the switch can be changed behind the agent's back, read its configuration back and re-apply the
   controller's (`cisco_drift.py` is the pattern).
6. Identity: pin whatever the switch presents (TLS certificate, SSH host key) on first use, as `pin.py` does.
7. Tests in `tests/test_<name>*.py`, fixtures from the real switch with addresses and serials replaced.
8. `docs/<name>.md`: what is translated to what, proven on which model and firmware, and what is not supported.
9. The image needs nothing new unless the backend needs a Python package: add it to `agent/requirements.txt` with
   its hashes (the file's header says how).
