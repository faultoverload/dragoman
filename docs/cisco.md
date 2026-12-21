# Catalyst backend

`agent/cisco.py` (`FAKE_BACKEND=cisco`) puts a Cisco Catalyst behind the agent. Tested on a 3850-24T and a
3850-12XS on IOS-XE 16.12.07. The Catalyst keeps its own OS; the agent talks to its management port.

## Read

On every inform, over RESTCONF (`Cisco-IOS-XE-interfaces-oper`, see Telemetry below): link, speed, duplex, flow
control, MTU and every counter of each mapped port. Also `Cisco-IOS-XE-matm-oper` (dynamic MAC entries; it names ports short, `Gi1/0/11`, the interface list
long, `GigabitEthernet1/0/11`), and once a minute `Cisco-IOS-XE-lldp-oper` (neighbours from
`lldp-intf-details`, which has the neighbour's chassis MAC; `lldp-entry` does not), `device-hardware-oper` (uptime, as
`current-time` minus `boot-time`: both are on the switch's clock, which is often wrong), `process-cpu-oper`,
`memory-oper`. Spanning-tree state per port, err-disabled ports, storm-control and port-security state and the
port-channels, once a minute in one SSH session (below).

A MAC entry carries no learn time on a Catalyst: it is reported with `age` 0 and the agent's tracker adds
`uptime`, the time since it first saw the address on that port (`docs/protocol.md`, "MAC table times"). A failed
MAC table read reports the last one read, so the clients do not look gone and then reconnected.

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

Still not read, so still made up: `autoneg` (the oper
`auto-negotiate` leaf says `false` for a gigabit port that `show interfaces status` shows as `a-full a-1000`, so it
is not trusted) and `dot1x`. `satisfaction` is computed from the counters, `anomalies` and `error_disabled` come from
the CLI (Alerts and aggregation state, below), and the capability masks from what the translator honours
(`docs/protocol.md`, "Capabilities": the Catalyst claims `fw_caps` 1025, `feature_caps` 533453, `stp_caps` 3,
`storm_control_caps` 1, `vlan_caps` 6, `sys_error_caps` 2 for its sensor-backed `overheating`, channels up to half
its mapped ports, 64 routed networks, 256 routes and 64 IPv4 ACL rules).

Found while checking counters, not fixed here: on IOS-XE 16.12 the oper model's `in-unicast-pkts` is the total of
packets received (it equals the CLI's "packets input"), and `in-broadcast-pkts` includes the multicasts (CLI:
"Received 1291 broadcasts (639 multicasts)"); the same holds for output. The agent adds the three, so `rx_packets`
and `tx_packets` are too high by the broadcasts and multicasts, and `rx_broadcast` / `tx_broadcast` include the
multicasts. Seen on both switches.

The inform is built from reads that are cached or run in about two seconds, so a slow or failed read costs one
poll's data, not the inform: a failed interface read re-sends the previous table, and a failed environment or
module read keeps its last good answer and is not retried until its cache expires.

## Write

Each `system_cfg` is translated (`render()`), compared with the switch's running config, and only the blocks
the switch does not run are sent as IOS commands over SSH (`cisco_session.py`, below). The record of the last push
(`cisco-applied.json` in the state directory) adds what the running config cannot say: which VLANs, port-channels
and SPAN sessions the agent made, so it removes those when the controller drops them (`docs/seed.md`,
"Reconciling against the running config"). A block with an IOS error keeps the switch's lines as its record, so it
is sent again with the next config or drift check; the blocks that went through are recorded. A push that breaks
off records nothing; the next drift check finds what is missing or left over (removals included, see Drift).
`CISCO_APPLY=0` logs the commands instead.

The first config after an adoption is held until it matches the switch, and the agent writes the switch's own
port settings into the controller to get there (`docs/seed.md`).

The agent reports a config's cfgversion to the controller only when the push went through whole (`apply()`
returns True; `CISCO_APPLY=0` counts as that). After refused lines (False) or a broken-off push (None) it keeps
reporting the previous one, the controller shows the switch as Provisioning and offers the config again, and the
agent pushes it again after 30 s, then 60, 120, ... up to 10 minutes (`docs/protocol.md`, "Lifecycle").

| UniFi | IOS |
|---|---|
| VLAN networks | `vlan N` (removed again with `no vlan N` when they go) |
| Port with nothing tagged | `switchport mode access`, `switchport access vlan <native>`, trunk lines cleared |
| Port with tagged VLANs | `switchport mode trunk`, `switchport trunk native vlan <native>`, `switchport trunk allowed vlan <native,tagged>`, access VLAN cleared |
| Port name | `description`, printable ASCII only and without `?` (typed on a vty, `?` calls up IOS's help and the line's echo never comes back), 200 characters at most; UniFi's defaults "Port N" / "SFP+ N" become `no description` |
| Port with no untagged VLAN (native "None") | not translated: IOS has no trunk without a native VLAN, so the port's VLAN and spanning-tree lines stay as they are; logged |
| Forced speed and duplex (gigabit ports) | `speed 10/100/1000`, `duplex full/half`; anything else logged, port left on auto |
| Spanning tree | global mode and priority, per-port portfast, BPDU guard and filter (below) |
| Device name (`resolv.host.1.name`) | `hostname` (see Port policy) |
| Storm control, isolation, port security | see Port policy |
| Aggregation (`opmode=aggregate`, `lag=<id>`) | `interface Port-channel<id>` carrying the master's VLAN and spanning-tree lines; each member gets the same VLAN lines plus `channel-group <id> mode active` (below) |
| Mirror (`opmode=mirror`, `mirror_port=<src>` on the destination) | `monitor session <dst port number> source interface <src> both` and `destination interface <dst>` |
| Port disabled (`switch.port.N.status=disabled`) | `shutdown`; every other port gets `no shutdown` |
| Jumbo frames | `system mtu 9198`, off: `system mtu 1500` |
| DHCP snooping | `no ip dhcp snooping vlan 1-4094`, `ip dhcp snooping vlan <carried VLANs>`, `no ip dhcp snooping information option`, `ip dhcp snooping`, `ip dhcp snooping trust` on the uplink (an aggregated uplink: its port-channel and every member); off, or with no valid `CISCO_UPLINK`: `no ip dhcp snooping`, `no ip dhcp snooping vlan 1-4094` |
| IGMP snooping per VLAN | `ip igmp snooping vlan N`, `... immediate-leave`, `... querier address <ip>`, each also in its `no` form (below) |
| Networks routed on the switch, switch static routes, DHCP server and relay, Isolate Network | `ip routing`, an SVI per network, `ip route`, `ip dhcp pool`, `ip helper-address`, an isolation access list (Layer 3, below) |
| Switch ACL rules (IPv4) | the access list `UNIFI-ACL` on every mapped port and port-channel, inbound (Switch ACL rules, below) |
| (always) | `lldp run`; `switchport nonegotiate` on every port (no DTP toward UniFi switches) |

PoE lines (`poe=…`) are ignored: the tested Catalysts have none, so a PoE-powered UniFi switch cannot sit behind
one of their ports. Logged, not translated yet: DHCP guard server addresses (IOS trusts ports, not servers;
snooping with the uplink trusted is the nearest match), MAC ACL rules and QoS profiles (neither is claimed; below),
802.1X (needs a RADIUS server, a key the agent would have
to print to log, and per-port modes that can lock clients out), and IGMP report suppression / unknown-multicast
flooding.

Not saved by default: saving is the operator's decision. With `CISCO_SAVE=1` the agent runs `write memory` after
every push IOS took without an error, never after a partial one. Unsaved, a reboot returns the switch to its
startup config; the agent notices and pushes everything again (Drift, below).

On a switch whose uplink is a UniFi switch, turn off `lldp transmit` and `cdp enable` on the uplink: otherwise the
UniFi switch lists the Catalyst's chassis MAC as an unknown neighbour. The agent still reads the UniFi switch from
LLDP (receive stays on). One port MAC remains visible to the controller as a client without an IP: the source of
the Catalyst's spanning-tree frames on the uplink.

Under rapid-PVST the Catalyst agrees with UniFi's RSTP only on VLAN 1 and is its own root for every other VLAN;
harmless on a single link, wrong with two. Use `CISCO_STP_MODE=mst` on a Catalyst with more than one path to UniFi
switches.

## Aggregation and mirroring

`agent/cisco_lagmirror.py`. Proved on the 3850-12XS (IOS-XE 16.12.07), two ports in a channel with no links up.

- The port-channel number is UniFi's lag id (IOS allows 1-128). The lowest member is the master: its VLAN settings
  go on the channel and on every member, so the members match the channel when they join. Spanning tree runs on
  the channel, so the master's edge and BPDU settings go on the channel too.
- Order of the commands: SPAN sessions that changed are removed, port-channels are built, member ports are written
  (`channel-group` last), then port-channels that are gone are deleted, then SPAN sessions are added.
- Joining: `channel-group N mode active` creates `Port-channelN` by itself if it is missing, and the new bundle
  shows `Po1(SD)` with the members `(D)` while no link is up. A change typed on the channel (the allowed VLAN list)
  reaches the members; one typed on a member does not, and IOS accepts a mismatch without an error (what a mismatched
  member does once its link is up was not tested), which is why the agent writes the same lines to both.
- Leaving: `no interface Port-channelN` alone leaves every member in `shutdown`. The agent therefore sends
  `no channel-group` on each member first, which leaves them up and keeping their own VLAN lines, then removes the
  channel. A member that moves to another lag is released first, because IOS keeps the old group until told.
  Since every config is compared with the running config (`docs/seed.md`), a `channel-group` on a port the
  controller does not aggregate counts as a difference of that port, so the member is written, led by
  `no channel-group`, before the channel goes. Without that, the first lab run of the merged round 2 code sent
  `no interface Port-channel1` alone (the members' blocks looked unchanged) and IOS shut both members. A channel
  made by hand on mapped ports is therefore undone by the drift check: its members leave it, the channel stays.
- SPAN: `source interface X both` is the default direction and `show running-config` prints it as
  `source interface X`. A second `source` line adds a source, it does not replace one, so a changed session is
  removed (`no monitor session N`) and built again. The session number is the destination's UniFi port number,
  which keeps it stable while others come and go. The mirror's destination keeps its normal VLAN lines.
- Not done: LACP timers and load-balance method, mirror direction (the config has no field for it, so `both`), a
  mirror whose source is not a mapped port (logged), and more sessions than the switch allows (IOS refuses; the
  agent retries).

Reporting: from `show etherchannel summary` and `show lacp neighbor`, once a minute (below); until the first read,
from the last applied config. Every member carries `lag_member` and `lag_idx`, each member but the lowest
`aggregated_by` (the lowest member's port number), and the lowest member `aggregate_num_ports`, `lacp_state` (per
member: `member_port`, `speed`, `active` = IOS bundled it, flag `P`) and `partner_system_id` when a partner answered.
A channel made by hand on the switch is reported until the drift check undoes it: it is what the switch does. Link state is each port's own.
Seen on the lab controller (Network 10.6.109) with a scratch agent on the 3850-12XS and a channel on two ports
without links (`Po7(SD)`, members `(D)`): it stored `lag_member`, `aggregate_num_ports` 2 and both `lacp_state`
rows (`active: false`, speed 0), and replaced `aggregated_by` with `false`: the controller computes that field from
its own port overrides, so it only shows an aggregation that UniFi configured. No LACP partner was available, so
`partner_system_id` and an `active: true` row are tested against the documented `show lacp neighbor` layout only.
The simulated switch reports the config-side fields, without `lacp_state`.

## Port disable and site settings

`agent/cisco_site.py` holds the port-disable and site-setting translation. Port disable, MTU, DHCP snooping and
IGMP render in both their on and off form, so a change back needs no bookkeeping. DHCP snooping needs
`CISCO_UPLINK` naming a mapped port: without a trusted port it would drop every DHCP offer, so the agent logs a
note and renders snooping off instead. On an aggregated uplink the trust goes on the port-channel (IOS keeps a
channel's trust state there) and on every member. The snooping lines (the "late" block) go after the interface
blocks and only if the trusted port's block went through in the same push; a refused trust line holds them back
until the next push. They are sent whole whenever one changes, starting with `no ip dhcp snooping vlan 1-4094`,
because `ip dhcp snooping vlan <list>` adds to IOS's list instead of replacing it. UniFi sends `dhcp_snoop` enabled by default, and
every port but the uplink gets `no ip dhcp snooping trust`, so a trust made by hand is undone: on a switch with a
DHCP server behind any other port, turn DHCP snooping off in UniFi before turning applying on.

IGMP: IOS keeps `ip igmp snooping vlan N immediate-leave` and `... querier address <ip>` while snooping is off on
the VLAN, and even after `no vlan N` (16.12). So snooping off renders `no ... immediate-leave`, `no ... querier
address` and `no ip igmp snooping vlan N`; snooping on renders `immediate-leave` and the querier address in their
on or `no` form; and a VLAN whose IGMP keys disappear (network deleted) gets its applied lines undone back to the
IOS defaults. IOS takes each `no` form without a word when nothing is set, and a new querier address replaces the
old one. Drift reports a leftover `immediate-leave` or querier address as unwanted. The keys come only from a UDM
capture (the lab controller sends none, docs/protocol.md).

Proven on the 3850-12XS (IOS-XE 16.12.07), each command and its undo: `shutdown` / `no shutdown` (status
`disabled`, then `notconnect`), `system mtu 9198` / `1500` (`show system mtu` follows at once, no reload),
`ip dhcp snooping` with a VLAN list that includes VLANs the switch does not have, `no ip dhcp snooping information
option`, `ip dhcp snooping trust`, `no ip dhcp snooping vlan 1-4094`, `ip igmp snooping vlan N immediate-leave`,
`ip igmp snooping vlan N querier address <ip>`. `ip igmp snooping vlan N querier` without an address is accepted
but does not appear in the running config, so it is not sent. IGMP through the agent's own render and push, each
step read back with `show running-config`: on with immediate-leave and a querier, off (the old code left both
lines behind; now none), on with a new querier address (one line, replaced), querier and immediate-leave off (no
IGMP line left), and the VLAN's keys removed (back to the defaults); drift found both lines when they were typed
back by hand and the repair removed them.


## Port policy

`agent/cisco_portpolicy.py`. What the controller sends was read from a lab controller (10.6): storm control as
`switch.port.N.stormctrl.status=enabled`, `.type=rate|level` and one key per kind that is set (`.bcast`, `.mcast`,
`.ucast`); `rate` is packets per second (0-1488095), `level` a percentage (0-100). Port security as
`switch.port.N.port-security=enabled` plus `port-security.mac.1..n`; the controller sends the key as `disabled` when off.

| UniFi | IOS |
|---|---|
| storm control `rate` | `storm-control {broadcast,multicast} level pps <n>` |
| storm control `level` | `storm-control {broadcast,multicast} level <percent>` |
| storm control unknown unicast (`ucast`) | logged, not translated (below) |
| isolation | `switchport protected` (protected ports reach only unprotected ones, as long as the uplink is not isolated) |
| port security, MAC list | `switchport port-security maximum <n>`, `violation restrict`, one `mac-address` per MAC, then `switchport port-security` |
| device name | `hostname` |

Proved on the 3850-12XS (IOS-XE 16.12.07), and the traps behind the shape of the code:

- The storm-control action stays the default (filter): UniFi drops the excess, it does not shut the port. `no
  storm-control action` alone is "Incomplete command"; the translator never sets an action. With one threshold IOS
  shows rising and falling equal.
- UniFi's `ucast` is unknown-unicast storm control; IOS's `storm-control unicast` counts all unicast, so a UniFi
  limit of 25 pps would throttle a server or uplink port to 25 pps. The agent logs the key and sends nothing
  (an earlier applied `storm-control unicast` line is removed like any other policy line).
- Port security uses `violation restrict` (drop and log). The default, shutdown, would err-disable the port,
  which UniFi never does.
- IOS refuses a `maximum` below the number of secure MACs held, with the message "Maximum is less than number of
  currently secured mac-addresses." - no leading `%`. "Configuration rejected." (a MAC bound to a VLAN the port
  does not carry) is the same. The agent's error check therefore matches those lines as well, or a failed push
  would be recorded as applied.
- So the order is: stale MACs removed, `maximum`, new MACs, and `switchport port-security` last. Removal runs
  before everything else in the push, while the VLANs the MACs name still exist on the port.
- `no switchport port-security` alone leaves `maximum`, `violation` and the MAC lines in the config. Turning a
  feature off therefore sends the negation of each policy line that the switch shows for the port and is no
  longer wanted (`undo()`); on the 12XS a push that turned everything on, changed it and turned it off left no policy line behind
  (the trunk mode of the test ports was put back by hand). The drift check runs the same comparison against the
  lines the switch shows for a port, so policy lines that are on the switch but not wanted (left by a push that
  broke off, or typed by hand, secure MACs included) are reported and removed too.
- On an access port a secure MAC binds to the access VLAN. On a trunk it binds to one VLAN only, so each MAC is
  written once per VLAN the port carries and `maximum` is MACs x VLANs (over 128 lines: native VLAN only, logged).
- Port security on with no valid MAC: IOS has no "allow nobody" (the lowest maximum is 1), so nothing is sent
  and the port stays open; logged. This fails open.
- A UniFi device name is applied as the IOS `hostname`: letters, digits and hyphens, starting with a letter, 63
  characters at most (the controller already strips spaces, dots, underscores and accents, "Core Switch_1.lab é"
  arrives as `CoreSwitch1lab`). The hostname is the CLI prompt: the session (below) takes the new name as the prompt after a
  `hostname` line, and a sanitised name always matches its prompt pattern. Verified live: a push that renamed the
  12XS in the middle of its own command list read every prompt, and a second push renamed it back. Clearing the
  name in UniFi sends the model's default name, which is applied like any other; a name that sanitises to nothing
  leaves the hostname alone.

## Layer 3

`agent/cisco_l3.py`, the keys in `docs/protocol.md` ("Layer 3, ACL rules and QoS"). The agent claims L3 routing, so
the controller offers the Catalyst as a network's router (Inter-VLAN routing on the switch) and as the device of a
switch static route. Nothing is rendered while `switch.routing_enabled` is false.

| UniFi | IOS |
|---|---|
| `switch.routing_enabled=true` | `ip routing` |
| each `switch.routing_interface.N` (the routed networks and the controller's transit, VLAN 4040) | `vlan <id>` (even if no port carries it), `interface Vlan<id>` with `description <name>`, `ip address <ip> <mask>`, `no shutdown` |
| `opmode=dhcp_relay`, `dhcp_relay.K.ip` | `ip helper-address <ip>` per server on the SVI |
| `opmode=dhcp_server`, `dhcp_server.*` | `ip dhcp pool UNIFI-<vlan>` with `network`, `default-router`, `dns-server`, `lease <d> <h> [<m>]`; `ip dhcp excluded-address` for the rest of the subnet (IOS leases from all of it otherwise) and for the SVI's own address if it lies in the range |
| `purpose=guest` (Isolate Network) | `ip access-list extended UNIFI-ISOLATE-<vlan>`: `deny` to and from each other network routed on the switch, then `permit ip any any`; applied `in` and `out` on the network's SVI |
| `route.K` with `gateway=<ip>` / `gateway=Null0` / `interface=<id>` | `ip route <prefix> <mask> <ip>` / `... Null0` / `... Vlan<id of that network>`; the transit's route 1 is the switch's default route |

Decisions:
- **Only what the agent made is removed.** `ip routing`, routes, excluded addresses, pools, SVIs and access lists
  that the applied record holds and the controller no longer wants are removed (`no ...`); the same lines made by
  hand are not. The order: access lists exist before an interface names them; routes and pools follow the SVIs;
  removed routes go before their SVI, `no ip routing` after the last SVI, a removed access list after the
  interfaces stopped naming it (`cisco_objects.py`, `commands()`).
- **VLAN 1 is never routed by the agent**: its SVI is the Catalyst's own in-band address in the base config, and
  UniFi keeps its default network on the gateway. VLANs 1002-1005 are IOS's.
- **The default route** via the transit goes into the global table. The agent's own management is in Mgmt-vrf on
  Gi0/0 and is not affected. IOS installs the route only while `Vlan4040` is up, i.e. while a port carrying VLAN
  4040 has a link: until the operator allows VLAN 4040 on the uplink (UniFi leaves that to them), the switch routes
  between its networks and has no way out, as a real UniFi switch in that state.
- **Isolate Network** keeps the network from the other networks this switch routes, both ways (the outbound list
  catches traffic routed into the network). The transit is left open: the gateway is the network's way out and,
  for networks the gateway routes, decides itself (disunified's reading, NOTICE). DHCP relay answers come from the
  switch itself and are not filtered by the outbound list.
- **Not done:** route distances (the controller does not push them), OSPF, BGP, routed ports and VRRP (not claimed:
  OSPF and BGP need their own bits and a routing daemon config the agent would have to translate, routed ports
  `no switchport` on a mapped port, VRRP a second switch), `switch.netconf.public.*` (unused).

IOS behaviour this relies on, proven on the 3850-12XS (16.12.07), each with its removal: `ip routing`; an SVI with
`ip address`, two `ip helper-address`, a description, `ip access-group <name> in` and `out` (a new SVI is up without
`no shutdown`; IOS shows neither); `ip route` via a next hop, to `Null0` and out of `Vlan<id>` (shown as typed; the
next-hop route is installed only once the next hop is reachable); `ip dhcp excluded-address` (shown as typed) and
`ip dhcp pool` (`default-router` and `dns-server` shown with a trailing space, `lease 0 1 0` as `lease 0 1`);
`no ip helper-address <ip>` removes that one server; `no interface Vlan<id>`, `no ip dhcp pool`, `no ip routing`.
The agent's own render and push, through the controller's three captured configs on two spare interfaces of the 12XS
(`Te2/1/1-2`, no module fitted, not in `CISCO_PORTS`): routed network with DHCP server, then relay with isolation
and ACL rules, an ACL change, a reorder, hand changes found by the drift check and put back, and the removal of all
of it; after each step the drift check found nothing, and nothing was left behind.

## Switch ACL rules

`agent/cisco_acl.py`. A UniFi switch applies its ACL rules to every port, inbound. The IPv4 rules become one extended
access list, `UNIFI-ACL`, in the controller's order, ending in `permit ip any any` (UniFi's rules allow what they do
not match; an IOS list denies it), applied as a port ACL (`ip access-group UNIFI-ACL in`) on every mapped port and
port-channel (and its members, which IOS accepts). Routed traffic is filtered as it enters the switch on a port.

| `switch.acl.ip.N` | ACL entry |
|---|---|
| `action=permit` / `deny` | `permit` / `deny` |
| `type=ip` / `tcp` / `udp` | `ip` / `tcp` / `udp` |
| `src.ip` / `dst.ip`: `any`, an address /32, a CIDR | `any`, `host <ip>`, `<network> <wildcard>` (host bits dropped: a network side arrives as its gateway's address) |
| `.port=<n>`; `.port_range=a-b` (`1-65535` = any) | `eq <n>`; `range a b`; nothing |

- **IOS drops an entry equal to one the list holds, without a word** (16.12; seen when a first version rewrote a
  changed list by sequence number: every entry that moved up was lost, and the push reported no error). So the
  list is written without sequence numbers, compared by the order of its entries, and changed in place: renumbered
  with spacing 1000 (`ip access-list resequence UNIFI-ACL 1000 1000`), the longest run of entries old and new share
  stays, each new entry goes in right after the kept entry before it (so it applies before the entry it replaces is
  deleted), the rest is deleted, and the list is renumbered 10, 20, ... An entry that only moves is deleted before it
  is written again, the one moment an entry is missing. The list is never deleted while it applies, which would let
  everything through. A rule that repeats an earlier one is written once.
- IOS shows well-known ports by name (`eq domain`, `eq www`) and pads `deny`; the drift check compares numbers
  (`cisco_objects.PORT_NAMES`, read from the 12XS for every named port).
- **Limits.** The agent claims 64 rules (`max_custom_ip_acls`), the number the UI lets a user assign. The controller
  expands a rule into one entry per protocol, address and port, so more than 512 entries (or a rule that cannot be
  translated) are logged on every config and **no** list is applied: a list cut short would let through what a
  later deny should stop. A 3850 has 3072 security ACEs (`show sdm prefer`, advanced template).
- **MAC rules are not claimed** (`max_custom_mac_acls` is not sent, so the UI greys the switch out for them): a
  3850 matches a MAC access list against non-IP frames only, so a rule that blocks a device would let its IP traffic
  through. A MAC rule that arrives anyway is logged.
- Proven on the 12XS: the list, its entries in every form above, `resequence`, `no <seq>`, the port ACL on an
  interface, a port-channel and a channel member, and the drift check against what IOS shows. No traffic was run
  through it (the 12XS has no links).

## QoS

UniFi's QoS profiles (the port editor's Pro AV QoS, `docs/protocol.md`) are not claimed, so the controller does not
offer them for the Catalyst. A profile is a list of policies, each matching DSCP, CoS or IP precedence (with
protocol and ports) and choosing an egress queue, optionally remarking too; every policy must name a queue, and the
presets only choose queues. On a 3850 that needs two things IOS cannot do the way UniFi means it:
- **Remark and queue in one class**: a 3850 policy-map class keeps one `set` action. Typed `set dscp 46` then `set
  qos-group 6` (the qos-group an egress policy would queue by), IOS kept the first and dropped the second without
  a word; `set qos-group 5` then `set cos 4` the same (16.12).
- **Queues**: a 3850 without an egress queuing policy puts all data traffic in one queue. Honouring UniFi's eight
  queues means an egress policy on every port, which changes how the 3850 shares its port buffers (Buffers on a 3850
  with a 10G uplink, below), a site-wide change UniFi has no setting for.
So the agent leaves QoS to the switch: a 3850 trusts DSCP and CoS by default, and `CISCO_QOS_SOFTMAX` sets the buffer
policy. QoS lines that arrive anyway are logged. Proven on the 12XS: class maps matching an access list (protocol,
port and DSCP), CoS and precedence, a policy-map with `set dscp`, `set cos` and `set precedence`, attached as
`service-policy input`, and removed again.

## Spanning tree

`agent/cisco_stp.py`. The global lines are one block (`@stp` in the applied record), sent whole when any of them
changes, because the MST region is a sub-mode whose lines cannot be sent on their own.

| UniFi `system_cfg` | IOS |
|---|---|
| `switch.stp.status=enabled`, `CISCO_STP_MODE=rapid-pvst` (default) | `spanning-tree mode rapid-pvst`, `spanning-tree vlan 1-4094 priority <n>` |
| the same with `CISCO_STP_MODE=mst` | `spanning-tree mst configuration` / `name unifi` / `revision 1`, `spanning-tree mode mst`, `spanning-tree mst 0 priority <n>` |
| `switch.stp.status=disabled` | nothing: spanning tree stays on (turning it off on a switch with two links loops it) |
| `stp.edge=enabled` | `spanning-tree portfast` (access port) or `spanning-tree portfast trunk` (trunk) |
| `stp.edge=auto` | `spanning-tree portfast` on an access port; `no spanning-tree portfast` on a trunk |
| `stp.edge=disabled` | `no spanning-tree portfast` (clears `portfast trunk` too) |
| `stp.bpdu_guard=enabled` | `spanning-tree bpduguard enable`, and globally `errdisable recovery cause bpduguard` |
| `stp.port_mode=disabled` | `spanning-tree bpdufilter enable` plus portfast, `no spanning-tree bpduguard` |

Decisions:
- **auto.** IOS has no RSTP auto-edge. An access port that hears a BPDU loses its edge status at once, so
  portfast there costs at most a hello interval of exposure; a trunk is likely another switch, so auto never
  makes a trunk an edge. UniFi's default port profile allows all VLANs, which the translator renders as a trunk:
  such a port still waits about 30 s after link-up (listening, learning) unless the port is set to edge or its
  tagged VLANs are blocked.
- **BPDU guard recovery.** A guarded port that hears a BPDU goes err-disabled. The controller shows that as an
  alert with a Re-enable action, but on 10.6.109 it lets Re-enable through only for a switch that claims loop
  protection, which the agent does not (Alerts and aggregation state, below). So IOS re-enables the port after its
  recovery interval (300 s by default) and the guard trips again if the BPDUs persist. The recovery line is on
  while any port has the guard and off otherwise.
- **STP off on a port** becomes BPDU filter: the port neither sends nor listens to BPDUs and forwards at once.
  Caveat: a loop through such a port is never detected, exactly as on a UniFi switch with STP off on the port.
- **Priority** is sent only if IOS takes it (multiples of 4096 up to 61440); anything else is logged.
- **MST** puts every VLAN in instance 0 (no instance lines), so the Catalyst and UniFi's RSTP switches form one
  common tree, and IOS computes MST path costs with the long method that UniFi uses (2000 for 10G, 20000 for 1G;
  seen live: a 10G uplink to a UniFi switch costs 2000 at both ends). Rapid-PVST talks to RSTP only on VLAN 1 and keeps the
  short method (2 and 4, as read from a 3850-24T). Changing the mode reconverges every port. The mode
  switch leaves the other mode's priority line cleared and the region config in place (inactive under rapid-PVST).

Live on a 3850-24T (16.12.07) carrying a server, uplinked by one 10G link to a USW-Pro-24-PoE that is the RSTP
root of a UDM Pro's site: moving the agent from rapid-PVST to MST pushed the `@stp` block (8 lines, saved) and cost no
ping at 2 s intervals. Afterwards the Catalyst runs one MST0 for VLANs 1-4094 with the UniFi switch as root of every
VLAN (under rapid-PVST it had called itself root of every VLAN but 1), its uplink root port `Bound(RSTP)` at cost
2000, the server port a forwarding edge, and the controller shows the same path cost at both ends of the link.

Proven on the 3850-12XS (16.12.07), commands rendered by the agent and pushed: both modes, the move between them,
portfast and portfast trunk, BPDU guard with its recovery, BPDU filter, and their removal. IOS answers portfast
with two notices that start with `%` (`%Warning: portfast should only be enabled ...` and `%Portfast has been
configured on <if> but will only have effect when the interface is in a non-trunking mode`, the second also on a
down access port); the push does not count those two as errors. A priority that is not a multiple of 4096 is
refused (`% Bridge Priority must be in increments of 4096`).

Read: `role`, `state`, path cost and edge status of each port go into the port table (`stp_role`, `stp_state`,
`stp_pathcost`, `stp_edge_port`). The agent asks `Cisco-IOS-XE-spanning-tree-oper:stp-details` first, but a 3850
on 16.12 leaves it empty (`stp-detail` answers 204 with no body, `stp-global` 404, with STP running on several
VLANs), and `openconfig-spanning-tree:stp` holds only the global config. So on a 3850 the values come from
`show spanning-tree` over SSH (one login a minute), whose table also marks edge ports (`P2p Edge`); the oper
model, where a switch fills it in, has no edge leaf, and the configured portfast stands in. IOS states map to
UniFi's: FWD forwarding, LRN learning, BLK/LIS/BKN discarding (the only state UniFi draws as blocked). Under
rapid-PVST a port has one entry per VLAN; the port table shows the one that forwards least, then the lowest
VLAN. A down port is `disabled`.

## One-off commands

`agent/cisco_cmd.py`, proven on the 3850-12XS (16.12.07) with the agent's own code:

| Controller | Catalyst |
|---|---|
| Locate on / off | `hw-module beacon on switch N` / `... off switch N` in config mode, for each stack member that holds a mapped port. Not part of the running config, so nothing to undo. `show beacon all` reads the state; the 3850-24T answers `NOT SUPPORTED` (no beacon LED), and the agent then only logs |
| PoE power-cycle | the controller sends it only for a port that reports PoE: posing as a USW Pro Aggregation, the lab controller refuses it with `api.err.InvalidTargetPort` and nothing reaches the agent. If it arrives: no PoE on these switches, logged. With `CISCO_POWERCYCLE_BOUNCE=1` the link is bounced instead: `shutdown`, `CISCO_POWERCYCLE_PAUSE` seconds (default 5), `no shutdown`, each in its own session so a dropped session cannot leave the port down. Never on the uplink (`CISCO_UPLINK`, or the detected one; a channel's MACs count for its lowest member), a port that is already shut down, or before the first port table read, when the uplink is not known yet |
| Restart | logged. With `CISCO_ALLOW_RELOAD=1`: `reload`, answering `no` to "System configuration has been modified. Save?" and Enter to `[confirm]`; once RESTCONF answers, the agent compares the controller's config with what the switch runs and pushes the difference |
| Re-enable an err-disabled port (`port-recovery`, `port`) | only if `show interfaces status err-disabled` lists the port at that moment: `shutdown`, `no shutdown`, then the list is read again and the result logged; the port's state is read again at the next inform. Runs whatever `CISCO_APPLY` says, like locate. The controller sends it only in the case described under Alerts |
| Reset stats (`clear-counters` with `port`, `clear-all-counters`) | `clear counters <port>` / `clear counters`, answering `[confirm]` with Enter. The RESTCONF counters follow at once (in-octets 0 on the next read) |
| SSH console (`FAKE_CONSOLE=1` only) | the Catalyst's CLI through the agent, behind a banner that says what it is, with the agent's Catalyst account. Not the controller's debug console, which is a WebRTC session (`build-ssh-session`) the agent does not offer: off by default |

On the 3850 `hw-module beacon` exists only in config mode (exec-mode `hw-module` has no `beacon`), and takes
`on|off` before `switch N`.

The reload dialog on a 3850-24T (16.12.07): `reload` asks `System configuration has been modified. Save?
[yes/no]:` only when the running config differs from the saved one, then `Reload command is being issued on Active
unit, this will reload the whole stack` / `Proceed with reload? [confirm]`. `[confirm]` reads one keystroke (`n`
cancels at once, no Enter needed). The agent answers Enter as CR and then waits up to 15 s: a dropped session is a
reload, a prompt means IOS did not take it, and the agent says so instead of reporting a reload. A first version
sent LF and closed the session at once; the switch kept running while the agent reported a reload. Allow reloads
only on a switch whose startup config brings its management address back, or the agent cannot reach it afterwards.

The console passes keystrokes through raw, so `?` help, completion and line editing are IOS's own. IOS ignores
window-size changes; the size the session started with stays. The account is the agent's, at full privilege: the
console is offered only to a login with the site's device credentials (`docs/protocol.md`, "Device SSH").

## Alerts and aggregation state

`agent/cisco_portstate.py`. The once-a-minute SSH session that reads `show spanning-tree` (Spanning tree, above)
also runs `show interfaces status err-disabled`, `show storm-control`, `show port-security`, `show etherchannel
summary` and `show lacp neighbor`. A command IOS refuses keeps the last reading of its part; before the first read
nothing is reported.

| Port table | Source | Rule |
|---|---|---|
| `error_disabled`, `error_disabled_reason` | `show interfaces status err-disabled` | Only for cause `bpduguard` (2) and `loopback` (1, IOS's keepalive loop detection). Any other cause (storm-control, psecure-violation, link-flap, ...) is logged and not sent |
| `anomalies` 1, 2 (4) | `show storm-control` | While the Filter State of the port's broadcast (B) or multicast (M) row reads `Blocking`, i.e. IOS is filtering a storm right now. 4 for an unknown-unicast (UU) row, which the agent never configures; IOS's `U` (all unicast) is not mapped |
| `anomalies` 256 | `show port-security` | When the port's SecurityViolation count grew since the last read (`violation restrict` drops and counts). A first read or a count that went down sets nothing |
| `satisfaction`, `satisfaction_reason` | counters | 100, less 10 (bit 1) once the port has dropped packets, less 15 (bit 2) once it has counted errors, up or down; as a USW-Pro-24-PoE scores its ports (`docs/protocol.md`) |
| aggregation fields | `show etherchannel summary`, `show lacp neighbor` | Aggregation and mirroring, above |

Why only two causes: the lab controller (10.6.109) turns `error_disabled` into an alert by `error_disabled_reason`:
2 raised "BPDU_GUARD_TRIGGERED" (`custom_anomalies` 2048), 1 raised "Loop Protection Triggered" (512), and a port
with `error_disabled` and no reason also raised "Loop Protection Triggered". A storm-control err-disable reported
that way would be a false loop alert. When the port is no longer err-disabled the alert goes to `STALED` by itself.

Re-enable (`port-recovery`): on 10.6.109 the controller answers the UI's Re-enable (`cmd/devmgr port-recovery`
with `port_idx`) with `api.err.NotSupported` unless the device claims `KEEPALIVE_LOOP_PROTECTION` in
`feature_caps`, and with `api.err.InvalidTargetPort` for a port that does not report `error_disabled`. The agent
does not claim loop protection (it does not translate `switch.port.N.keepalive`), so today the Re-enable button
does not reach it and IOS's errdisable recovery brings a BPDU-guarded port back. The handler is there for when it
does: proven end to end on the lab controller with a scratch agent on the 3850-12XS that claimed the loop-protection
bit and reported the 12XS's one err-disabled port (Te2/0/1, err-disabled by storm-control from an earlier link) as
BPDU guard, both only in that scratch copy. Re-enable arrived as `{"cmd": "port-recovery", "port": 1}`, the agent
found the port in the err-disabled list, sent `shutdown` / `no shutdown`, and the port read `notconnect` with its
running config unchanged; on the next read the controller dropped `error_disabled` and the alert went to `STALED`.
On a UDM Pro (Network 11.2.51) the controller side behaved the same with a scratch simulated switch reporting a
BPDU-guard err-disable (docs/protocol.md, "Port alerts"). No port on the 12XS could be err-disabled again for a
BPDU-guard capture (no links), nor on the live 24T (no spare port with a link), so the BPDU-guard and
loopback mappings are tested against IOS's documented cause names only.

Reset stats: the UI's per-port and whole-switch Reset Stats are `cmd/devmgr clear-switch-port-counters`
(`port_idx`) and `clear-switch-counters`; the device receives `{"cmd": "clear-counters", "port": N}` and
`{"cmd": "clear-all-counters"}` (captured on 10.6.109). Proven on the 12XS through the lab controller: Te2/0/1's
counters (111255 octets in) read 0 on RESTCONF and in the controller's port table after the first, and "Last
clearing of show interface counters" moved on every port after the second.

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
- In configuration mode IOS shows only the first 20 characters of the hostname (`a-hostname-of-twenty(config)#`
  for a longer name; the exec prompt shows it whole). The session takes a 20-character prompt name as the hostname
  it starts with; before this, a UniFi name longer than 20 characters stalled every push at its `hostname` line
  (found on a 3850-24T).
- A prompt that leaves configuration mode, no answer within 15 s, or a closed session stops the push. Nothing is
  recorded and the next config or drift check sends it again.

## Identity pinning

`agent/pin.py`. The agent sends the Catalyst's admin password over RESTCONF (basic auth) and SSH, so it pins the
switch's identity on first use, in `pins.json` in the state directory:

- RESTCONF: the SHA-256 of the TLS certificate (the Catalyst's is self-signed, so no CA check), compared right
  after the handshake and before the request with its password is written.
- SSH: the host key. With a pin, asyncssh checks it during the key exchange, so a different key ends the
  connection before authentication. The console and the one-off command sessions use the same pin.
- A mismatch refuses the connection and logs an error naming both fingerprints (repeated at most every 5 minutes
  per identity); reads keep their last data, pushes count as broken off and are retried. Kept data has a limit:
  after `CISCO_STALE_MAX` seconds (default 600) of failed RESTCONF reads, for any reason, the port table is still
  the last one read but its byte rates are no longer repeated (they read as idle, so the controller's traffic
  graphs show the gap) and a warning names how long reads have failed. Link states and clients stay as last read:
  the controller has no field for "unknown", and a port reported down would be a different lie. A pin refused only
  for RESTCONF leaves SSH, and so applying, working: the log is the only full account. After replacing or
  resetting a switch, or giving it a new key or certificate, restart the agent once with `CISCO_REPIN=1`: the
  first connection of each kind takes the new identity (logged as a warning), later ones are checked. An
  unreadable `pins.json` stops the agent instead of trusting anything.
- First use trusts whatever answers: start the agent on a management network you trust.
- Save the switch's config once after it made its self-signed certificate and SSH key (`show startup-config`
  lists the `TP-self-signed-...` trustpoint): an unsaved switch is expected to make new ones after a reload (not
  tried here), and the agent then refuses it until it is re-pinned.

Proven on the 3850-12XS with the agent's code from a scratch process: the first run pinned both, and the values
matched `openssl s_client` (certificate SHA-256) and `ssh-keyscan` (RSA key) run separately; the second run was
checked and passed; with other identities in `pins.json` both connections were refused (asyncssh disconnected
before authentication: "Host key is not trusted"); `CISCO_REPIN=1` re-pinned both to the switch's real ones.

## Drift

`cisco_drift.py` keeps the record honest:

- **Reboot.** The switch's uptime gives its boot moment on the agent's clock, kept in `cisco-boot.json`. A boot
  moment more than 120 s later than the stored one, seen while running or after an agent restart, means the
  switch runs its startup config: at the next tick the controller's config is compared with it and the difference
  pushed, retried while the session fails. The record is kept (it says which VLANs the agent made). The one
  exception is a reload the agent ran itself (Restart with `CISCO_ALLOW_RELOAD=1`), which does the same once the
  switch answers.
- **Verification.** Every `CISCO_VERIFY_MIN` minutes (default 10; the first check runs once the agent has a
  config) the agent reads `show running-config` and `show vlan brief`. It compares them with the rendered config,
  block by block. Only blocks that differ are pushed again: a whole port block, or only the missing global lines.
  A repaired port block is compared with what the switch shows for it, so port-policy lines the switch has and
  the controller does not want (storm control, `switchport protected`, port security and its MACs) are removed
  first; render() writes only their "on" form, so they are also checked for separately (`unwanted: ...`). If the
  repair fails, the switch's lines stay in the record, and the next push removes them as well.
  Each difference is logged (`drift on <block>: ...`). With `CISCO_APPLY=0` the check only logs.
- **Normalising.** IOS 16.12 leaves defaults out of the running config: `speed auto`, `duplex auto`,
  `switchport access vlan 1`, `switchport trunk native vlan 1`, an allowed list of all VLANs, `spanning-tree
  vlan ... priority 32768` and `spanning-tree mst 0 priority 32768`, `system mtu 1500`, IGMP snooping on a VLAN
  (only its `no` form is shown), `ip dhcp snooping information option` (likewise), `switchport port-security
  maximum 1`, a removed description. It writes VLAN lists as ranges (`1,20-22,30`, the DHCP snooping list too) and long
  lists over several `allowed vlan add` lines. `spanning-tree mode` is always shown, even after `no spanning-tree
  mode`. It rewrites some lines the agent types: a SPAN line gets the short interface name and loses the default
  `both`, a storm-control percentage reads `10.00`, a round pps rate is shortened (`pps 2000` reads `pps 2k`, `1500`
`1.5k`, `1200000` `1.2m`, while `1250` stays; the agent compares the numbers), and a secure MAC reads `0200.0000.0007` without `vlan N` for
  the port's native VLAN. In an access list it shows well-known ports by name and pads `deny`, in a DHCP pool it
  adds trailing spaces and drops zero lease minutes (Layer 3 and Switch ACL rules, above).
  In VTP server mode (the default) VLANs are not in the running config at all, so VLANs are checked against
  `show vlan brief`. Lines are compared per setting (one value per family, such as the mode or the native VLAN),
  so order and IOS's own spelling do not matter. A line the agent never writes (`no cdp enable` on an uplink) is
  not drift; a hand-made `shutdown` is, since the agent writes `no shutdown` on every port UniFi has enabled.
- **No loops.** If a block shows the same difference again right after a clean re-push, IOS writes that line
  differently from the agent, or keeps refusing it. The block is logged once and left alone until its desired
  lines change.

Proven on the 3850-12XS with the agent code run from a scratch copy against the switch and its controller
config: with no drift, a check took 0.9 s. A hand change (one port made an access port in VLAN 30 with a
description, and `no lldp run`) was reported as three differences on that port plus `missing: lldp run`. The
repair was nine lines (`lldp run` and that port's block), and the next check found the switch clean. The same
read-only check against a 3850-24T carrying production traffic (26 ports, 8 VLANs, a non-default native VLAN,
descriptions, hand-made `no cdp enable` / `no lldp transmit` on the uplink) found no drift, in 2.3 s.
`write memory` (`CISCO_SAVE=1`) was proven on a 3850-24T: after a push the saved config matched the running one
(`show archive config differences`, certificate encoding aside).

## Bootstrapping a Catalyst

`cisco/setup-switch.sh` sends `cisco/base-config.txt` over the console (via `cisco/console.py` on whatever machine
the console cable is plugged into): hostname, management address on Gi0/0 (Mgmt-vrf), Vlan1 address, a local
admin, SSH v2, HTTPS, NETCONF and RESTCONF. NETCONF answers within seconds; RESTCONF returns 502 for about two
minutes after `restconf`. The 3850-12XS may come up as stack member 2 (ports `Te2/0/x`). On the 3850-24T's
C3850-NM-2-10G uplink module only slots 3 and 4 are 10G (`Te1/1/3`, `Te1/1/4`); slots 1 and 2 are 1G.

## Results

- First push to a fresh 3850-24T: 207 lines in 8.5 s, no IOS errors. A change in the controller (port name, an
  access VLAN, STP priority) reached the switch 1.4 s after the controller sent it.
- Against a UDM Pro on Network 11.2.51: adopted like a USW Pro 24, the site's 7 networks translated (266 lines), a
  server on a trunk port with a non-default native VLAN, uplinked at 10G to a USW-Pro-24-PoE. The controller
  showed its real ports, traffic, uplink, the server as a client on the right port, and the switch in the
  topology. Moving the server's cable cost about 40 s, mostly spanning tree (see Spanning tree).
- Go-live on the same 3850-24T, a server on one port and a 10G uplink to the UDM's core switch, every change
  made in the UDM: port name and disable, storm control (unknown unicast logged), isolation, port security with a
  secure MAC per carried VLAN, their removal, LACP channel and SPAN session and their removal, hostname both ways,
  portfast trunk with BPDU guard on the server port, DHCP snooping with the uplink trusted (the server's lease
  renewal passed, binding on its port, nothing dropped), locate (no LED on the 24T, logged; the controller shows
  it), and a drift check that removed storm control, isolation and a description typed by hand. A Restart reloaded
  the switch: the server was off for 5 minutes and came back on the saved config before RESTCONF answered; the
  agent then pushed and saved the controller's config once (its own reload, no second push). The controller showed
  the real STP state (server port forwarding as edge, uplink as root port), temperature and the uplink's module.
  Found there and fixed: the 20-character prompt cut, the reload confirmation, and storm-control pps forms.
- Re-adopting under a new `FAKE_MAC` with applying paused: the new device's default config was blocked, the
  port settings were restored in the controller, and the next config translated to "nothing to change". The
  agent now does this itself, with applying on (`docs/seed.md`).
- MAC learn times and port rates on the live 3850-24T, read-only (the backend's port table read twice, 32 s apart,
  by a separate process): 41 MAC entries reported with `uptime` 0 and then 32, `age` 0; the uplink's `bytes-r`
  about 4 MB/s on the second read, 0.0 on the first.

## Buffers on a 3850 with a 10G uplink

With a 10G uplink feeding 1G access ports, the 3850's default per-port buffer share drops packets in microbursts
even at low average load: one access port measured 228 output drops per second at about 16 Mbit/s and 2,300
packets/s (about 10% of the packets). `qos queue-softmax-multiplier 1200` (global; lets a port borrow more of the
shared buffer) took it to 0 per second at the same load, with no interruption. The agent manages it with
`CISCO_QOS_SOFTMAX`: a multiplier (100-1200) sets the line, `default` sets IOS's default 100 (IOS refuses a bare `no qos queue-softmax-multiplier`, and leaves 100 out of the
running config), unset leaves
the switch's own setting alone. Drift checks it against IOS's default, and a first push held after an adoption treats
a difference in it as harmless: it is the operator's buffer policy, not a controller setting. The base config
(`cisco/base-config.txt`) sets 1200 for a new switch.
