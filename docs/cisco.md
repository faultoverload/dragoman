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
| Device name (`resolv.host.1.name`) | `hostname` (see Port policy) |
| Storm control, isolation, port security | see Port policy |
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

Logged, not translated yet: link aggregation, mirroring, locate and power-cycle.

Not saved: the agent never runs `write memory`. Saving is the operator's decision; until then a reboot returns the
switch to its startup config while the agent's record still says applied, and the agent re-applies only when it
restarts or the controller sends a new config.

On a switch whose uplink is a UniFi switch, turn off `lldp transmit` and `cdp enable` on the uplink: otherwise the
UniFi switch lists the Catalyst's chassis MAC as an unknown neighbour. The agent still reads the UniFi switch from
LLDP (receive stays on). One port MAC remains visible to the controller as a client without an IP: the source of
the Catalyst's spanning-tree frames on the uplink.

## Port policy

`agent/cisco_portpolicy.py`. What the controller sends was read from a lab controller (10.6): storm control as
`switch.port.N.stormctrl.status=enabled`, `.type=rate|level` and one key per kind that is set (`.bcast`, `.mcast`,
`.ucast`); `rate` is packets per second (0-1488095), `level` a percentage (0-100). Port security as
`switch.port.N.port-security=enabled` plus `port-security.mac.1..n`; the controller sends the key as `disabled` when off.

| UniFi | IOS |
|---|---|
| storm control `rate` | `storm-control {broadcast,multicast,unicast} level pps <n>` |
| storm control `level` | `storm-control {broadcast,multicast,unicast} level <percent>` |
| isolation | `switchport protected` (protected ports reach only unprotected ones, as long as the uplink is not isolated) |
| port security, MAC list | `switchport port-security maximum <n>`, `violation restrict`, one `mac-address` per MAC, then `switchport port-security` |
| device name | `hostname` |

Proved on the 3850-12XS (IOS-XE 16.12.07), and the traps behind the shape of the code:

- The storm-control action stays the default (filter): UniFi drops the excess, it does not shut the port. `no
  storm-control action` alone is "Incomplete command"; the translator never sets an action. With one threshold IOS
  shows rising and falling equal.
- `unicast` on this platform is all unicast, UniFi's is unknown unicast. Not checked with traffic: no link to
  load on the lab 12XS.
- Port security uses `violation restrict` (drop and log). The default, shutdown, would err-disable the port,
  which UniFi never does.
- IOS refuses a `maximum` below the number of secure MACs held, with the message "Maximum is less than number of
  currently secured mac-addresses." - no leading `%`. "Configuration rejected." (a MAC bound to a VLAN the port
  does not carry) is the same. The agent's error check therefore matches those lines as well, or a failed push
  would be recorded as applied.
- So the order is: stale MACs removed, `maximum`, new MACs, and `switchport port-security` last. Removal runs
  before everything else in the push, while the VLANs the MACs name still exist on the port.
- `no switchport port-security` alone leaves `maximum`, `violation` and the MAC lines in the config. Turning a
  feature off therefore sends the negation of each policy line that was applied and is no longer wanted
  (`undo()`, from the record in `cisco-applied.json`); on the 12XS a push that turned everything on, changed it and turned it off left no policy line behind
  (the trunk mode of the test ports was put back by hand). MACs configured on the switch by hand are not in that record and stay.
- On an access port a secure MAC binds to the access VLAN. On a trunk it binds to one VLAN only, so each MAC is
  written once per VLAN the port carries and `maximum` is MACs x VLANs (over 128 lines: native VLAN only, logged).
- Port security on with no valid MAC: IOS has no "allow nobody" (the lowest maximum is 1), so nothing is sent
  and the port stays open; logged. This fails open.
- A UniFi device name is applied as the IOS `hostname`: letters, digits and hyphens, starting with a letter, 63
  characters at most (the controller already strips spaces, dots, underscores and accents, "Core Switch_1.lab é"
  arrives as `CoreSwitch1lab`). The hostname is the CLI prompt: the SSH reader looks for `[\w-]+(\(..\))?[#>]`
  at the end of the output, which a sanitised name always satisfies. Verified live: a push that renamed the
  12XS in the middle of its own command list read every prompt, and a second push renamed it back. Clearing the
  name in UniFi sends the model's default name, which is applied like any other; a name that sanitises to nothing
  leaves the hostname alone.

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
