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
| Port disabled (`switch.port.N.status=disabled`) | `shutdown`; every other port gets `no shutdown` |
| Jumbo frames | `system mtu 9198`, off: `system mtu 1500` |
| DHCP snooping | `ip dhcp snooping vlan <carried VLANs>`, `no ip dhcp snooping information option`, `ip dhcp snooping`, `ip dhcp snooping trust` on the uplink; off: `no ip dhcp snooping`, `no ip dhcp snooping vlan 1-4094` |
| IGMP snooping per VLAN | `ip igmp snooping vlan N` / `no ip igmp snooping vlan N`, `... immediate-leave`, `... querier address <ip>` |
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

Logged, not translated yet: link aggregation, mirroring, storm control, isolation, the device name, locate and
power-cycle, DHCP guard server addresses (IOS trusts ports, not servers; snooping with the uplink trusted is the
nearest match), 802.1X (needs a RADIUS server, a key the agent would have to print to log, and per-port modes that
can lock clients out), port security and IGMP report suppression / unknown-multicast flooding.

`agent/cisco_site.py` holds the port-disable and site-setting translation. Each setting renders in both its on and
off form, so a change back needs no bookkeeping. DHCP snooping needs `CISCO_UPLINK`: without a trusted port it
would drop every DHCP offer, so the agent logs a note and leaves it alone. Its enable lines are sent after the
interface blocks, so the uplink is trusted before snooping starts. UniFi sends `dhcp_snoop` enabled by default:
turning applying on for a switch that already carries a DHCP server behind a port other than the uplink needs that
port trusted by hand first. The IGMP keys were not observed in the lab controller (docs/protocol.md), so that path
is tested against a production capture only.

Proven on the 3850-12XS (IOS-XE 16.12.07), each command and its undo: `shutdown` / `no shutdown` (status
`disabled`, then `notconnect`), `system mtu 9198` / `1500` (`show system mtu` follows at once, no reload),
`ip dhcp snooping` with a VLAN list that includes VLANs the switch does not have, `no ip dhcp snooping information
option`, `ip dhcp snooping trust`, `no ip dhcp snooping vlan 1-4094`, `ip igmp snooping vlan N immediate-leave`,
`ip igmp snooping vlan N querier address <ip>`. `ip igmp snooping vlan N querier` without an address is accepted
but does not appear in the running config, so it is not sent.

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
