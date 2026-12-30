# Cisco Catalyst 3750G backend (classic IOS 12.2, SSH CLI), read-only

`DEVICE_BACKEND=cisco12` logs in to a classic Catalyst over SSH, reads it with `show` commands, and shows it in the
UniFi controller. It is for the IOS 12.2 line (the 3750G, the 2900/3500 family), which has no RESTCONF and no
NETCONF: everything the agent knows comes from the command line. **It is read-only: it never changes the switch.**
The controller's config is compared with the switch's and logged, and never sent.

The existing Catalyst backend (`agent/cisco.py`, `docs/cisco.md`) reads over RESTCONF and is for IOS-XE. This one
does not share its read path, only its shape. The SNMP backend (`docs/catalyst-snmp.md`) also covers classic
Catalysts; this one reads over the command line, for a switch that has SSH and no SNMP (the one measured here has
SNMP off).

## What was measured, and on what

Everything below was measured on **one** switch, on **one** day: a **Cisco WS-C3750G-24T-S** (24 10/100/1000Base-T
copper ports, no SFP cage, no PoE) on **IOS 12.2(55)SE4** (the `ipbasek9` image). The output was recorded over SSH
with read-only `show` commands on 2026-12-24 and redacted (the client MAC addresses are masked by
`tools/mask-captures.py`); the recorded files are the fixtures in `tests/fixtures/cisco12/`.

**The agent has run against this switch, read-only, and the switch shows in a UniFi controller.** The parsers are
tested against the recorded output (`tests/test_cisco12.py`), and the inform cycles against the emulator
(`tests/cisco12_emulator.py`), which answers as this switch does. Every claim below says which: **PROVEN-IN-LAB** (a
test proves it), **EMULATED** (proved against the recorded output or the emulator, not against a switch), or
**UNPROVEN-ON-HARDWARE** (the reason it is not claimed is a hardware fact that was measured, but the behaviour on a
running switch was not seen).

### The switch

| | Measured |
|---|---|
| Model | WS-C3750G-24T-S: 24 gigabit copper ports, **no** SFP cage (`show inventory`: `PID: WS-C3750G-24T-S`) |
| Firmware | 12.2(55)SE4, the `ipbasek9` image (`show version`: `C3750-IPBASEK9-M`, Version 12.2(55)SE4) |
| Management | SSH on port 22, privilege 15. The management address is **on an SVI** (`Vlan10`, 192.0.2.2/27): the switch is managed **in band**, through the trunk that carries VLAN 10 |
| SNMP | **Off** (`show snmp`: `SNMP is not enabled`) |
| PoE | **None.** `show power inline` answers `n/a` for the module and lists no port: this model has no PoE port |
| Temperature | **Not available.** `show env all` is `% Invalid input detected at '^' marker.` — the `ipbasek9` image has no environmental sensor command |
| Memory | `show memory statistics` answers; the Processor row is the switch's memory, the I/O pool is not |
| Trunks | `Gi1/0/23` and `Gi1/0/24`, both `802.1q`, native VLAN 10, allowed `1-4094` (`show interfaces trunk`) |
| Neighbour | One CDP neighbour: an SG300-10PP on `GigabitEthernet1/0/23` (`show cdp neighbors detail`). LLDP is off (`% LLDP is not enabled`), so CDP is the only source |

### The model

The controller draws a device's faceplate from the `model` field of its inform and offers it only the features that
model has, so the model is a choice with consequences. This backend poses as **USW-Pro-24** (`US24PRO2`, system id
60215) — see `agent/cisco12_model.py` for the reasons in full.

* **It is the closest 24-port UniFi switch without PoE.** The 3750G-24T-S has 24 copper ports and no PoE at all.
  Every UniFi 24-port model that carries PoE (`US24PRO`, `US24P250`, `US24PL2`, `USPM24P`, ...) would put PoE
  controls in the controller for ports that cannot do PoE, and the agent would have to answer every PoE request
  with "not possible".
* **It has 2 SFP+ cages, and this switch has none.** The cages are the model's, and the controller draws them: the
  two ports the switch does not have are left out of the inform's port table, so the controller draws them empty.
  The state is the switch's; the faceplate is the model's.
* **It is the model the project already uses for gigabit Catalysts** (`docs/testing.md`, `docs/cisco.md`) and the one
  the 10.6.x controller accepts.
* **What it is not:** `US24` (USW 24 G1) and `USL24` (USW 24 G2) are also 24-port switches without PoE, but they are
  the older G1/G2 models with 2 SFP (1G) cages and fewer features.

The model's own limits (the counts the controller reads) are what the switch can do, not what the model can do: a
3750G has 48 port-channel numbers and runs 2 SPAN sessions at a time, and the agent offers no more aggregations
than there are ports to put in them.

## Read

Everything the agent knows about the switch comes from `show` commands over one SSH session per read cycle
(`agent/cisco12.py`, `STATE`). The session sends `terminal length 0` first: IOS 12.2 pages otherwise, and a page
break in the middle of a table makes the parser read the wrong columns. The commands are the ones that were run
against the real WS-C3750G-24T-S on 2026-12-24; the answers are in `tests/fixtures/cisco12`.

### What each inform field is filled from

| Inform field | `show` command it comes from | Notes |
|---|---|---|
| port `name` | `show interfaces status` | The Description column of the port ("host-1"). Empty on most ports of this switch |
| port `up` | `show interfaces status` | The Status column is "connected". "notconnect", "disabled", "err-disabled", "inactive", "monitoring" and "sfpAbsent" are all down |
| port `enable` | `show interfaces status` | False when the Status column says "disabled" |
| port `speed` | `show interfaces status` | "a-1000" is 1000 Mbit/s; "a-full" is full duplex. A port that is not connected has no speed: it is 0, not made up |
| port `full_duplex` | `show interfaces status` | The Duplex column, "a-full" or "a-half"; "auto auto" on a down port |
| port `rx_bytes`, `rx_packets`, `rx_multicast`, `rx_broadcast`, `tx_bytes`, `tx_packets`, `tx_multicast`, `tx_broadcast` | `show interfaces counters` | In and out octets and packet kinds. The output has several tables, one per kind, and the same port is in more than one of them |
| port `rx_fcs_errors`, `rx_align_errors`, `rx_runts`, `rx_giants`, `rx_undersize`, `rx_single_collisions`, `rx_multi_collisions`, `rx_late_collisions`, `rx_excess_collisions`, `rx_carrier_sense`, `rx_errors` | `show interfaces counters errors` | The error table. A counter the switch does not report is left out of the inform, not filled with 0 |
| port `tx_errors`, `tx_discards` | `show interfaces counters errors` | Same table |
| port `mac_table`, `mac_table_count` | `show mac address-table` | The clients on the port. The switch gives no learn time, so the agent's tracker adds it (`docs/protocol.md`, "MAC table times") |
| port `stp_role`, `stp_state`, `stp_pathcost` | `show spanning-tree` | The per-port block of the tree |
| port `stp_edge_port` | `show spanning-tree` | The portfast state of the port. How a port is set up as an edge is not read back: the switch decides that itself, so it is left out of the comparison with the controller |
| `uptime` | `show version` | "uptime is 39 weeks, 4 days, 16 hours, 18 minutes" |
| `service_mac` | `show version` | The `Base ethernet MAC Address` line, in lower case. The controller knows the switch by `DEVICE_MAC`, a pseudo-MAC. A neighbour that names the switch's real MAC matches no device unless the inform carries that MAC as `service_mac`; without it a device behind another switch can be drawn under the wrong one. Not sent when the switch does not say it; a read that lacks it keeps the last one (`docs/protocol.md`, "Informs") |
| `system-stats.cpu` | `show processes cpu` | The five-second CPU load, as a percentage string |
| `sys_stats.mem_total`, `sys_stats.mem_used`, `system-stats.mem` | `show memory statistics` | The Processor row only: the I/O pool is not the switch's memory. The percentage is the agent's own arithmetic on the two numbers |
| `lldp_table` | `show cdp neighbors detail` | LLDP is off on this switch, so CDP is the only source of neighbours (see below). A neighbour whose CDP Device ID is not a MAC address is left out: the controller draws a neighbour by its chassis MAC |
| `has_temperature`, `general_temperature`, `overheating` | `show env all` | **Not filled.** The IPBASEK9 image has no environmental sensor command: the switch answers `% Invalid input detected at '^' marker.` The parser is written for the IOS 12.2 output ("Temperature Value: 33 Degree Celsius"), but it is never called with an answer on this image, so the inform says nothing about the temperature |
| `has_fan`, `fan_level` | `show env all` | **Not filled**, for the same reason. There is no fan state to report |
| `total_max_power`, `poe_power_used` | none | 0: the WS-C3750G-24T-S has no PoE port (`poe_budget()`). A supply rating is not a PoE budget |
| `stp_priority` | `show spanning-tree` | The switch's own bridge priority is read and used in the comparison with the controller's config. The inform carries the default 32768 (`agent/dragoman.py`) |
| `sfp_found`, `sfp_vendor`, `sfp_part` | none | Not sent: this switch has no SFP cage in the tested model, and `show interfaces status` names no media type the agent can map to a module |
| `dot1x_mode`, `dot1x_status` | none | Not sent: only the IOS-XE backend fills them (`agent/cisco_dot1x.py`). This backend claims no 802.1X feature, so the controller sends none |
| `flowctrl_rx`, `flowctrl_tx` | none | Not sent: IOS 12.2's `show interfaces status` does not say whether flow control is on |
| port `poe_mode`, `poe_enable`, `poe_good`, `poe_class` | none | Not sent: no PoE port exists on this switch, so the model claims no PoE |

The facts that the inform has no field for are kept for the operator
(`backend.facts()`): the trunks and their allowed VLANs, the per-port switchport settings, the err-disable
reasons and their recovery, the storm control, the port security, the SPAN sessions, the SVIs and their
addresses, the routes, the DHCP pools and bindings, the IP access lists, the etherchannels, the inventory and the
spanning-tree mode.

### What is not filled, and why

* **Temperature and fan.** `show env all` is invalid input on this image (the IPBASEK9 has no environment sensor
  command). The switch refuses it with `% Invalid input detected at '^' marker.`, the read path leaves the command
  out and goes on, and the inform says nothing about a temperature it cannot measure. Nothing is made up.
* **LLDP neighbours.** `show lldp neighbors detail` answers `% LLDP is not enabled`: LLDP is off on this switch.
  The neighbours come from CDP instead. A switch with LLDP off can never show the controller a topology the CDP
  neighbours do not describe.
* **PoE.** The WS-C3750G-24T-S has no PoE: there is no PoE port, no PoE budget, and the read path does not ask
  for `show power inline` in the inform cycle. A 3750G-48-POE would answer it; that model was not measured here.
* **Link aggregation.** `show etherchannel summary` reports 0 channels: this switch runs no port-channel. The
  backend claims no LACP feature, so the controller sends none.
* **Layer 3.** The switch is managed in band: its address is on an SVI and it is reachable only through the trunk
  that carries that VLAN. The backend never claims layer 3 and never writes an address. So the routes, the SVIs and the DHCP pools are read for the operator but not sent to
  the controller.
* **Port security, storm control, IP access lists, SPAN sessions.** `show port-security` reports no secure port,
  `show storm-control` no filter and `show ip access-lists` prints nothing: the features are off on this switch.
  `show monitor` says there is no SPAN session. The features are not claimed, so the controller offers none.
* **Counters the switch does not report.** A counter missing from the table is left out of the inform, not filled
  with 0, so the controller does not show a counter that was never read.
* **The learn time of a MAC entry.** The switch does not report one: the agent's tracker adds it from what it has
  seen itself.

### The read cycle

One SSH session per read cycle, one `show` command after another, the prompt after each one ending the answer.
A command the switch refuses leaves an empty answer, is logged and the read goes on: the refusal is a measured
fact of this image, not the end of the read. A read that the parser does not understand (garbled output, a table
that is not a table) is a failed read: the agent keeps the last good port table and says it is stale, and only
stops informing when the reads have failed for ten minutes.

### Layer 3: read, never written

The switch **routes the network**: five SVIs (Vlan1, Vlan10, Vlan20, Vlan30, Vlan40), five connected routes, a DHCP
pool per VLAN, and `show ip dhcp binding` with the leases. All of it is read.

None of it is written (the backend is read-only), and none of it is claimed to the controller:

* **The management SVI (Vlan10) is never written.** Its address is the agent's own way in.
* **No routed network, no static route, no DHCP server, no helper address.** The backend claims no `l3-routing`
  feature, so `max_l3_intf` and `max_static_routes` are 0 and the controller offers no routing for this device.
  A 3750G can do all of it — this is a **choice**, not a hardware limit: the agent does not touch the routing of a
  switch that carries the network, and the network's routing is not the controller's business.
* **The DHCP pools are read, not written.** The switch is the DHCP server for the VLANs it routes. The controller's
  DHCP settings are for the UniFi gateway's own pool; pushing them here would put a second server on the same
  segments.
* **The SVIs are reported as facts** (`backend.facts()["ip_interfaces"]`), so the operator can see what the switch
  routes for without the agent ever changing it.

The reason in one line: **the agent reads the layer 3 of the switch and claims none of it, because the switch's
layer 3 is the network's and the controller is not the network's router.**

## Running it

    DEVICE_BACKEND=cisco12
    CISCO12_HOST=192.0.2.2
    CISCO12_USER=reader
    CISCO12_PW=***            # in the secrets file, never in the environment of a shell that others read
    CISCO12_PORTS=Gi1/0/1-24

`CISCO12_PORTS` maps the switch's ports onto the controller's (`auto` reads them from the switch, `Gi1/0/1-24` sets
them), `CISCO12_UPLINK` names the uplink port, and `CISCO12_REPIN` pins the switch's SSH host key.

**The model has a default of its own.** `DEVICE_MODEL`, `DEVICE_MODEL_DISPLAY` and `DEVICE_SYSID` are the agent's
defaults for the devices it does not know the faceplate of; this backend's switch has its own model, so
`Backend.model` is `US24PRO2` / `USW-Pro-24` / `60215` (`agent/backend.py`, `agent/cisco12_model.py`). A setting you
give wins over it, one by one.

`docs/deploy.md` has the full table and the image, the state directory and the secrets. The login needs `show`
commands only; a read-only account is enough.

## The scratch controller

**Run on 2026-12-28 against the real 3750G**, read-only: UniFi Network 10.6.111 with a restored backup, in
a Docker network that has no route to the rest of the network (`internal: true`), the agent reaching the switch through an SSH tunnel.
The switch was adopted as a USW-Pro-24 with its 24 ports and the SG300 as the LLDP neighbour of gi1/0/23. The
first config was held until the controller was seeded from the switch (the networks of VLAN 10 and 40 had to exist
in the controller first); after it the plan was "nothing to change". The switch's running config was the same
before and after (only the NTP clock-period counter moved). No change was sent.

The one test that needs a real UniFi Network controller is
`tests/test_cisco12_controller.py::TheScratchController::test_the_agent_adopts_and_keeps_the_device`. It is
**skipped** unless a scratch controller is running and its address is given:

    SCRATCH_CONTROLLER_URL=http://192.0.2.1:8080
    SCRATCH_DEVICE_MAC=74:83:c2:00:00:2a
    python -m unittest tests.test_cisco12_controller.TheScratchController -v

**The test was not run: no Docker was available.** The skip reason it prints is in the code:

    no scratch controller: set SCRATCH_CONTROLLER_URL and SCRATCH_DEVICE_MAC (docs/cisco12.md, 'The scratch controller')

The scratch controller is a throwaway one: the self-hosted `linuxserver/unifi-network-application` 10.6.x with
`mongo:7.0`, as `docs/testing.md` describes. Start it as that page says, wait for it to answer, then:

    SCRATCH_CONTROLLER_URL=http://127.0.0.1:8080 \
    SCRATCH_DEVICE_MAC=74:83:c2:00:00:2a \
    python -m unittest tests.test_cisco12_controller.TheScratchController -v

What the test does: it starts the agent against the **emulated** switch, points it at the scratch controller, and
checks that the agent adopts, that the controller stores the device with the model's name and the claims, and that
the device stays in the controller's list afterwards. The rest of the controller file (adoption, inform cycles,
restarts, layer 3) runs against the emulator and needs no controller.

## Testing

`tests/test_cisco12.py` runs the read path against the recorded output; `tests/test_cisco12_controller.py` covers the
controller integration: adoption, stability across inform cycles, survival of a controller and an agent restart,
layer 3 and the scratch controller. `tests/cisco12_emulator.py` is the emulator: an SSH server that answers as this
switch does.

The whole suite: `python -W ignore -m unittest discover -s tests -t .`. The project's lint/type pass is
`python tools/env-table.py --check`, which checks that the settings table in `docs/deploy.md` matches
`agent/settings.py`.

## What is not here yet

* **Everything that changes the switch.** There is no write path in this backend: no VLAN, port, name, spanning-tree
  or other change is translated or sent. It is meant to come as a separate change once it has been tried on the
  real switch.
* **The scratch controller test has not been run.** The command is above.
* **This guide covers the 3750G over SSH only.** The IOS-XE Catalyst is `docs/cisco.md`, and classic Catalysts over
  SNMP are `docs/catalyst-snmp.md`.
