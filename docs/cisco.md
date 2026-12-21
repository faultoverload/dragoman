# Catalyst backend

`agent/cisco.py` (`FAKE_BACKEND=cisco`) puts a Cisco Catalyst behind the agent. Tested on a 3850-24T and a
3850-12XS on IOS-XE 16.12.07. The Catalyst keeps its own OS; the agent talks to its management port.

## Read

On every inform, over RESTCONF (`ietf-interfaces:interfaces-state`): link, speed and every counter of each mapped
port. Also `Cisco-IOS-XE-matm-oper` (dynamic MAC entries; it names ports short, `Gi1/0/11`, the interface list
long, `GigabitEthernet1/0/11`), and once a minute `Cisco-IOS-XE-lldp-oper` (neighbours from
`lldp-intf-details`, which has the neighbour's chassis MAC; `lldp-entry` does not), `device-hardware-oper` (uptime, as
`current-time` minus `boot-time`: both are on the switch's clock, which is often wrong), `process-cpu-oper`,
`memory-oper`.

The uplink is `CISCO_UPLINK`, or else the up port with the most learned MACs.

## Write

Each `system_cfg` is translated (`render()`), compared with the last config applied (`cisco-applied.json` in the
state directory) and only the changed blocks are sent as IOS commands over SSH (`cisco_session.py`, below). A
block with an IOS error keeps its old record, so it is sent again with the next config or drift check; the
blocks that went through are recorded. `CISCO_APPLY=0` logs the commands instead.

| UniFi | IOS |
|---|---|
| VLAN networks | `vlan N` (removed again with `no vlan N` when they go) |
| Port with nothing tagged | `switchport mode access`, `switchport access vlan <native>`, trunk lines cleared |
| Port with tagged VLANs | `switchport mode trunk`, `switchport trunk native vlan <native>`, `switchport trunk allowed vlan <native,tagged>`, access VLAN cleared |
| Port name | `description` (UniFi's defaults "Port N" / "SFP+ N" become `no description`) |
| Forced speed and duplex (gigabit ports) | `speed 10/100/1000`, `duplex full/half`; anything else logged, port left on auto |
| STP on, RSTP | `spanning-tree mode rapid-pvst`, `spanning-tree vlan 1-4094 priority <n>` |
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

Logged, not translated yet: link aggregation, mirroring, storm control, isolation, the device name, locate and
power-cycle.

Not saved by default: saving is the operator's decision. With `CISCO_SAVE=1` the agent runs `write memory` after
every push IOS took without an error, never after a partial one. Unsaved, a reboot returns the switch to its
startup config; the agent notices and pushes everything again (Drift, below).

On a switch whose uplink is a UniFi switch, turn off `lldp transmit` and `cdp enable` on the uplink: otherwise the
UniFi switch lists the Catalyst's chassis MAC as an unknown neighbour. The agent still reads the UniFi switch from
LLDP (receive stays on). One port MAC remains visible to the controller as a client without an IP: the source of
the Catalyst's spanning-tree frames on the uplink.

## Results

- First push to a fresh 3850-24T: 207 lines in 8.5 s, no IOS errors. A change in the controller (port name, an
  access VLAN, STP priority) reached the switch 1.4 s after the controller sent it.
- Against a UDM Pro on Network 11.2.51: adopted like a USW Pro 24, the site's 7 networks translated (266 lines), a
  server on a trunk port with a non-default native VLAN, uplinked at 10G to a USW-Pro-24-PoE. The controller
  showed its real ports, traffic, uplink, the server as a client on the right port, and the switch in the
  topology. Moving the server's cable cost about 40 s, mostly spanning tree (below).
- Re-adopting under a new `FAKE_MAC` with applying paused: the new device's default config was blocked, the
  port settings were restored in the controller, and the next config translated to "nothing to change".

## Kinks

- A newly linked port waits about 30 s (rapid-PVST listening and learning): UniFi's `stp.edge` should map to
  `spanning-tree portfast` / `portfast trunk`.
- UniFi runs RSTP with untagged BPDUs, the Catalyst rapid-PVST, so for VLANs other than 1 the Catalyst considers
  itself root. Harmless on a single link; wrong with two. MST is likely the better match.
- PoE: the tested Catalysts have none, so `poe=…` lines are ignored. A PoE-powered UniFi switch cannot sit behind
  a non-PoE Catalyst port.

## Sessions

`cisco_session.py` drives the CLI one line at a time: it writes a line, waits for that line's echo, then for the
prompt after the echo; the text in between is that line's output. The login prompt arrives before anything is
typed, so a reader that stops at the first prompt it sees runs one command behind from then on and reads each
error with the next command. Behaviour proven on the 3850-12XS (16.12.07):

- Refusals come as `% Invalid input detected at '^' marker.` (after a caret line), and some without a `%`:
  `vlan 4095` answers `Command rejected: Bad VLAN list ...`. Both count as errors.
- A line wider than the terminal is echoed scrolled: backspaces, rewrites and a `$` for the cut-off start. The
  session renders the echo as a terminal would and matches the end of the line. It asks for a 511-column
  terminal, so this is rare.
- IOS keeps the first 252 typed characters of a line and silently drops the rest: a long `switchport trunk
  allowed vlan` list lost its end, and the cut `194` became VLAN 19. Lines over 240 characters are therefore
  split (`allowed vlan <first part>`, then `allowed vlan add ...`, as IOS writes long lists itself; 133 VLANs
  went in as three lines and IOS held exactly that set); any other over-long line is not sent and its block
  counts as failed.
- `interface TenGigabitEthernet2/0/13` (no such port) leaves the prompt at `(config)`; the block's lines would
  then run as global commands, so they are not sent. The same applies to any line that should open a sub-mode.
- A prompt that leaves configuration mode, no answer within 15 s, or a closed session stops the push. Nothing is
  recorded and the next config or drift check sends it again.

## Drift

`cisco_drift.py` keeps the record honest:

- **Reboot.** The switch's uptime gives its boot moment on the agent's clock, kept in `cisco-boot.json`. A boot
  moment more than 120 s later than the stored one, seen while running or after an agent restart, drops the
  applied record. The whole config is then pushed again at the next tick, retried while the session fails.
- **Verification.** Every `CISCO_VERIFY_MIN` minutes (default 10; the first check runs once the agent has a
  config) the agent reads `show running-config` and `show vlan brief`. It compares them with the rendered config,
  block by block. Only blocks that differ are pushed again: a whole port block, or only the missing global lines.
  Each difference is logged (`drift on <block>: ...`). With `CISCO_APPLY=0` the check only logs.
- **Normalising.** IOS 16.12 leaves defaults out of the running config: `speed auto`, `duplex auto`,
  `switchport access vlan 1`, `switchport trunk native vlan 1`, an allowed list of all VLANs, `spanning-tree
  vlan ... priority 32768`, a removed description. It writes VLAN lists as ranges (`1,20-22,30`) and long lists
  over several `allowed vlan add` lines. `spanning-tree mode` is always shown, even after `no spanning-tree mode`.
  In VTP server mode (the default) VLANs are not in the running config at all, so VLANs are checked against
  `show vlan brief`. Lines are compared per setting (one value per family, such as the mode or the native VLAN),
  so order and IOS's own spelling do not matter. A line the agent never writes (`no cdp enable` on an uplink, a
  hand-made `shutdown`) is not drift.
- **No loops.** If a block shows the same difference again right after a clean re-push, IOS writes that line
  differently from the agent, or keeps refusing it. The block is logged once and left alone until its desired
  lines change.

Proven on the 3850-12XS with the agent code run from a scratch copy against the switch and its controller
config: with no drift, a check took 0.9 s. A hand change (one port made an access port in VLAN 30 with a
description, and `no lldp run`) was reported as three differences on that port plus `missing: lldp run`. The
repair was nine lines (`lldp run` and that port's block), and the next check found the switch clean. The same
read-only check against a 3850-24T carrying production traffic (26 ports, 8 VLANs, a non-default native VLAN,
descriptions, hand-made `no cdp enable` / `no lldp transmit` on the uplink) found no drift, in 2.3 s.
`write memory` (`CISCO_SAVE=1`) is covered by unit tests only.

## Bootstrapping a Catalyst

`cisco/setup-switch.sh` sends `cisco/base-config.txt` over the console (via `cisco/console.py` on whatever machine
the console cable is plugged into): hostname, management address on Gi0/0 (Mgmt-vrf), Vlan1 address, a local
admin, SSH v2, HTTPS, NETCONF and RESTCONF. NETCONF answers within seconds; RESTCONF returns 502 for about two
minutes after `restconf`. The 3850-12XS may come up as stack member 2 (ports `Te2/0/x`). On the 3850-24T's
C3850-NM-2-10G uplink module only slots 3 and 4 are 10G (`Te1/1/3`, `Te1/1/4`); slots 1 and 2 are 1G.
