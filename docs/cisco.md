# Catalyst backend

`agent/cisco.py` (`FAKE_BACKEND=cisco`) puts a Cisco Catalyst behind the agent. Tested on a 3850-24T and a
3850-12XS on IOS-XE 16.12.07. The Catalyst keeps its own OS; the agent talks to its management port.

## Read

On every inform, over RESTCONF (`Cisco-IOS-XE-interfaces-oper`, see Telemetry below): link, speed, duplex, flow
control, MTU and every counter of each mapped port. Also `Cisco-IOS-XE-matm-oper` (dynamic MAC entries; it names ports short, `Gi1/0/11`, the interface list
long, `GigabitEthernet1/0/11`), and once a minute `Cisco-IOS-XE-lldp-oper` (neighbours from
`lldp-intf-details`, which has the neighbour's chassis MAC; `lldp-entry` does not), `device-hardware-oper` (boot
time), `process-cpu-oper`, `memory-oper`.

The uplink is `CISCO_UPLINK`, or else the up port with the most learned MACs.

## Telemetry

`agent/cisco_telemetry.py` fills the inform with what the switch reports. Every path was read on a 3850-24T (DAC in
`Te1/1/3`, live links) and a 3850-12XS (no links, no modules) on IOS-XE 16.12.07.

| Inform field | Source (RESTCONF, `/restconf/data/`) | Notes |
|---|---|---|
| port `up`, `enable`, `speed`, `full_duplex`, `flowctrl_rx/tx`, `jumbo` | `Cisco-IOS-XE-interfaces-oper:interfaces/interface?fields=name;admin-status;oper-status;last-change;speed;mtu;statistics;ether-state` | Up is `oper-status: if-oper-state-ready`. Speed is `ether-state/negotiated-port-speed` (`speed-1gb`); the `speed` leaf is a nominal 1.024 Gbit/s on a gigabit port. Jumbo = MTU above 1500. One read, 1.9 s on the 24T (the ietf-interfaces read it replaces took 6 s); it is the only read made on every inform |
| port counters | same, `statistics` | In/out octets, packet kinds, discards, errors |
| `link_down_count` | same, `last-change` and `statistics/num-flaps` | `num-flaps` stayed 0 on every port seen, including one whose link had changed, and an admin shutdown of a never-linked port did not move it. The agent therefore also counts, across informs, an up-to-down change or a moved `last-change` on a port that stays up; the larger number is reported, from zero at agent start. `last-change` carries a different sub-second part on every read, so only whole seconds are compared. A link cycled between two informs that left no trace in `last-change` would be missed; `num-flaps` was never seen to count a real flap, so this is unproven on a switch with a link to pull |
| `sfp_found`, `sfp_vendor`, `sfp_part`, `sfp_serial`, `sfp_rev`, `sfp_compliance` | `Cisco-IOS-XE-transceiver-oper:transceiver-oper-data` (cached 60 s) | Only modules with `present: true`; the DAC reads vendor `OEM`, part `SFP-H10GB-CU3M`, compliance `SFP-10GBase-CX1` shown as `10GBASE-CX1`. An empty cage reports `sfp_found: false`. A switch with no modules answers 204 with an empty body |
| `sfp_temperature`, `sfp_txpower`, `sfp_rxpower`, `sfp_current` | same, `internal-temp`, `output-power/instant`, `input-power/instant`, `laser-bias-current/instant` | Left out when all four read 0.0, which is what the DAC reports (`show interfaces transceiver detail`: "Diagnostic Monitoring is not implemented"). **Not proven:** no optic with DOM was at hand, so the units (dBm, mA) are the CLI's, and the model has no supply voltage (`sfp_voltage` is never sent) |
| `general_temperature`, `has_temperature`, `overheating` | `Cisco-IOS-XE-environment-oper:environment-sensors` (cached 30 s) | The hotter of the inlet and outlet air sensors (32 C against 22 C inlet and 39 C ASIC hotspot on the 24T). `overheating` is any temperature sensor RED. The hotspot has its own limits (yellow 105 C) and is not shown as the temperature |
| `has_fan` | same, sensors named `FAN - ...` | Present on both. `fan_level` is not sent: the 3850 reports no fan speed (environment-oper has state `Normal` only; platform-oper's fan `speed` property reads `0C` and so does every power-supply property), so no number is invented. Fan state changes are not forwarded: UniFi's inform has no field for a failed fan |
| `total_max_power` | none | 0: the tested Catalysts have no PoE, and a supply rating is not a PoE budget |

Power supplies (`Power Supply A/B`: `Normal`, or `Shutdown` with no input) have no place in a UniFi inform that we
know of; a supply changing state is logged by the agent. On both tested switches supply A is `Shutdown`: one supply
fitted.

Still not read, so still made up: STP role, state, path cost and edge flag (`Cisco-IOS-XE-spanning-tree-oper:stp-details`
answers an empty body on 16.12.07; the information is only in `show spanning-tree` over SSH), `autoneg` (the oper
`auto-negotiate` leaf says `false` for a gigabit port that `show interfaces status` shows as `a-full a-1000`, so it
is not trusted), `satisfaction`, `anomalies`, the capability masks, and `dot1x`.

The inform is built from reads that are cached or run in about two seconds, so a slow or failed read costs one
poll's data, not the inform: a failed interface read re-sends the previous table, and a failed environment or
module read keeps its last good answer and is not retried until its cache expires.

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
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

Logged, not translated yet: link aggregation, mirroring, storm control, isolation, the device name, locate and
power-cycle.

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
