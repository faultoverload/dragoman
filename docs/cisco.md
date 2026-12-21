# Catalyst backend

`agent/cisco.py` (`FAKE_BACKEND=cisco`) puts a Cisco Catalyst behind the agent. Tested on a 3850-24T and a
3850-12XS on IOS-XE 16.12.07. The Catalyst keeps its own OS; the agent talks to its management port.

## Read

On every inform, over RESTCONF (`ietf-interfaces:interfaces-state`): link, speed and every counter of each mapped
port. Also `Cisco-IOS-XE-matm-oper` (dynamic MAC entries; it names ports short, `Gi1/0/11`, the interface list
long, `GigabitEthernet1/0/11`), and once a minute `Cisco-IOS-XE-lldp-oper` (neighbours from
`lldp-intf-details`, which has the neighbour's chassis MAC; `lldp-entry` does not), `device-hardware-oper` (boot
time), `process-cpu-oper`, `memory-oper`.

The uplink is `CISCO_UPLINK`, or else the up port with the most learned MACs.

## Write

Each `system_cfg` is translated (`render()`), compared with the last config applied (`cisco-applied.json` in the
state directory) and only the changed blocks are sent as IOS commands over SSH. An IOS error (`%` line) keeps the
old record, so the next config retries. `CISCO_APPLY=0` logs the commands instead.

| UniFi | IOS |
|---|---|
| VLAN networks | `vlan N` (removed again with `no vlan N` when they go) |
| Port with nothing tagged | `switchport mode access`, `switchport access vlan <native>`, trunk lines cleared |
| Port with tagged VLANs | `switchport mode trunk`, `switchport trunk native vlan <native>`, `switchport trunk allowed vlan <native,tagged>`, access VLAN cleared |
| Port name | `description` (UniFi's defaults "Port N" / "SFP+ N" become `no description`) |
| Forced speed and duplex (gigabit ports) | `speed 10/100/1000`, `duplex full/half`; anything else logged, port left on auto |
| STP on, RSTP | `spanning-tree mode rapid-pvst`, `spanning-tree vlan 1-4094 priority <n>` |
| Aggregation (`opmode=aggregate`, `lag=<id>`) | `interface Port-channel<id>` carrying the master's VLAN lines; each member gets the same lines plus `channel-group <id> mode active` (below) |
| Mirror (`opmode=mirror`, `mirror_port=<src>` on the destination) | `monitor session <dst port number> source interface <src> both` and `destination interface <dst>` |
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

Logged, not translated yet: storm control, isolation, the device name, locate and
power-cycle.

## Aggregation and mirroring

`agent/cisco_lagmirror.py`. Proved on the 3850-12XS (IOS-XE 16.12.07), two ports in a channel with no links up.

- The port-channel number is UniFi's lag id (IOS allows 1-128). The lowest member is the master: its VLAN settings
  go on the channel and on every member, so the members match the channel when they join.
- Order of the commands: SPAN sessions that changed are removed, port-channels are built, member ports are written
  (`channel-group` last), then port-channels that are gone are deleted, then SPAN sessions are added.
- Joining: `channel-group N mode active` creates `Port-channelN` by itself if it is missing, and the new bundle
  shows `Po1(SD)` with the members `(D)` while no link is up. A change typed on the channel (the allowed VLAN list)
  reaches the members; one typed on a member does not, and IOS accepts a mismatch without an error (what a mismatched
  member does once its link is up was not tested), which is why the agent writes the same lines to both.
- Leaving: `no interface Port-channelN` alone leaves every member in `shutdown`. The agent therefore sends
  `no channel-group` on each member first, which leaves them up and keeping their own VLAN lines, then removes the
  channel. A member that moves to another lag is released first, because IOS keeps the old group until told.
- SPAN: `source interface X both` is the default direction and `show running-config` prints it as
  `source interface X`. A second `source` line adds a source, it does not replace one, so a changed session is
  removed (`no monitor session N`) and built again. The session number is the destination's UniFi port number,
  which keeps it stable while others come and go. The mirror's destination keeps its normal VLAN lines.
- Not done: LACP timers and load-balance method, mirror direction (the config has no field for it, so `both`), a
  mirror whose source is not a mapped port (logged), and more sessions than the switch allows (IOS refuses; the
  agent retries).

Reporting: the port table is read back from the last applied config, no extra state. The aggregation master carries
`aggregate_num_ports` and `lag_idx`, each other member `aggregated_by` (the master's port number) and `lag_idx`.
These are the fields the controller's own web code reads (`aggregated_by`, `aggregate_num_ports`, `lag_idx`); they
were found there, not captured from a real switch, and the simulated switch reports them too (not yet seen on a
running controller). Link state is still each port's own.

Not saved: the agent never runs `write memory`. Saving is the operator's decision; until then a reboot returns the
switch to its startup config while the agent's record still says applied, and the agent re-applies only when it
restarts or the controller sends a new config.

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
- No drift check: a reboot of an unsaved switch is not noticed.
- PoE: the tested Catalysts have none, so `poe=…` lines are ignored. A PoE-powered UniFi switch cannot sit behind
  a non-PoE Catalyst port.

## Bootstrapping a Catalyst

`cisco/setup-switch.sh` sends `cisco/base-config.txt` over the console (via `cisco/console.py` on whatever machine
the console cable is plugged into): hostname, management address on Gi0/0 (Mgmt-vrf), Vlan1 address, a local
admin, SSH v2, HTTPS, NETCONF and RESTCONF. NETCONF answers within seconds; RESTCONF returns 502 for about two
minutes after `restconf`. The 3850-12XS may come up as stack member 2 (ports `Te2/0/x`). On the 3850-24T's
C3850-NM-2-10G uplink module only slots 3 and 4 are 10G (`Te1/1/3`, `Te1/1/4`); slots 1 and 2 are 1G.
