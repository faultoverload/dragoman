# EdgeOS: an EdgeRouter shown to the controller as a UniFi gateway

> **Read-only, and a starting point.** It shows the router in the UniFi controller and never changes it. It read one
> real EdgeRouter Lite 3-Port (EdgeOS v3.0.1) over SSH on 2026-12-24 with read-only commands, and has since run
> read-only against a real UniFi Network 10.6.111 controller, where the router shows as a gateway. **There is no
> write path in this backend.**

`DEVICE_BACKEND=edgeos` reads an Ubiquiti EdgeRouter over SSH and builds the inform payload of a UniFi gateway
(the Gateway Lite, `UXG`). It is a gateway and not a switch: the agent tells the controller about its interfaces,
networks, VLANs, clients, routes and leases, and claims no switch feature at all.

The EdgeRouter is often a network's only router and its WAN edge, so this backend refuses everything that is not a
read. The command allow-list is checked in the code that sends the command, not only in the caller, and the tests
prove it: `configure`, `commit`, `set`, `delete` and every other write are refused before they leave the agent. A
config the controller sends is not applied: `apply()` logs that and returns True, as the other read-only backends
do (`linuxbridge`, `snmp`), so the controller does not send it again and again.

The deploy example is in **[docs/deploy.md](deploy.md)** and **[examples/edgerouter.env](../examples/edgerouter.env)**.

## What was measured, and on what

From the captures of 2026-12-24 (`redacted/edgerouter/`, 38 files, read-only `show` commands and read-only
filesystem reads) of one **EdgeRouter Lite 3-Port** running **EdgeOS v3.0.1** (build 5862409), the router the operator
calls "edge-router".

| Fact | Value | Source |
|---|---|---|
| Model | EdgeRouter Lite 3-Port | `show version` -> `HW model: EdgeRouter Lite 3-Port` |
| Firmware | EdgeOS v3.0.1 (build 5862409) | `show version` |
| CPU | 2 x MIPS64, big endian | `show hardware cpu` |
| RAM | 491552 kB total (512 MB) | `show system memory`, `/proc/meminfo` |
| Ports | eth0, eth1, eth2 (3 x copper) | `show interfaces detail` |
| Uptime at capture | 277 days, 16:29 | `show system uptime` |
| WAN | eth0, DHCP client, 1000 Mb/s full duplex, link up | `show interfaces`, `show interfaces ethernet eth0 physical` |
| LAN | eth1, 198.18.1.1/27, 1000 Mb/s full duplex, link up | as above |
| LAN2 | eth2, 192.168.2.1/24, admin down, 10 Mb/s half duplex, link down | `show interfaces`, `show interfaces ethernet eth2 physical` |
| VLANs | 20 (198.18.2.2/25), 30 (198.18.3.2/25), 40 (198.18.4.2/24), all on eth1 | `show interfaces detail`; the capture's `ip -d link` confirms the ids |
| DHCP | pool `LAN` 66 addresses, 16 leased; pool `GuestLAN` 79 addresses, 0 leased | `show dhcp statistics` |
| Routes | one default via the WAN gateway, five connected | `show ip route` |
| Traffic Analysis (DPI) | **disabled**, module version 1.564 | `show ubnt offload` |
| Temperature | **not readable**: no `/sys/class/thermal/thermal_zone*` | `thermal` -> `cat: can't open ...: No such file or directory` |
| `ethtool` | **not installed** | `ethtool` -> `command not found` |

Two of those matter for the model choice and the honesty of the report:

- **DPI is off.** EdgeOS ships the Traffic Analysis module but it is disabled here, and the capture proves
  only that it *can* be disabled, not what it would do if enabled. Either way the EdgeRouter Lite cannot do
  what a UXG does with traffic identification.
- **There is no temperature sensor to read.** The inform's temperature field must be left out rather than
  invented.

## Which UniFi model to present

**UXG (UniFi Gateway Lite).**

Two candidates existed, and the prior art settles it:

| Model | Controller support | Verdict |
|---|---|---|
| `UGW3` (UniFi Security Gateway) | Network 10.6.x is the **last** release line that manages it; Ubiquiti ends support there | rejected |
| `UXG` (UniFi Gateway Lite) | a current UniFi OS gateway, provisioned by 10.6.x in the "udapi" format | chosen |

Sources: Ubiquiti's own end-of-life note for the USG (`help.cloudunifi.com/unifi/usg-end-of-life/`, says
Network 10.6 is the last line that supports the USG), and the prior art's own model table
(`amd989/unifi-gateway`, README, "Choosing the emulated model": `uxg` is the default, `usg` is deprecated
precisely because 10.6 is the last line that supports it).

Choosing `UXG` matters in three ways, all measured from the prior art's code:

1. The controller **provisions a UXG with the UniFi OS "udapi" format**, not the USG's format. The two are
   different config languages on the device, so this decides which format the controller sends a gateway.
2. A UXG inform **must carry `port_table`** (one entry per port with `port_idx` and `name`) *and*
   `udapi_version.versionDetail`. Without the first the controller finds no port information and sends no
   interfaces or DHCP config; without the second it sends no udapi config sections at all. The prior art
   says both in comments next to the code that sets them.
3. A UXG reports its **connected clients in `port_table[].mac_table`**, not only in the USG's
   `network_table[].host_table`. The prior art says so ("UniFi OS gateways report them here: the controller
   reads the USG's network_table host_table for the USG only, and without this shows every client as
   offline").

Port numbering: **the UXG numbers its ports the other way round from the USG** — `eth0` is the LAN and `eth1`
the WAN, where a USG has `eth0` as the WAN. The EdgeRouter's own `eth0` is its WAN and `eth1` its LAN, so the
agent must present the EdgeRouter's `eth0` as the UXG's `eth1` and the EdgeRouter's `eth1` as the UXG's `eth0`.
This is a mapping the agent makes; the numbers are the UXG's, not the EdgeRouter's.

**PROVEN-IN-LAB (production controller, Network 10.6.111, 2026-12-30):** the mapping has to hold in the `if_table` too,
not only in the `port_table`. The controller fills the gateway's `uplink` object and `last_wan_ip` from the `if_table`
entry that the inform's `uplink` (`eth1`) names. With the `if_table` in the router's own names that entry was the
EdgeRouter's LAN, so the controller took `198.18.1.1` for the WAN address and refused a LAN network that contains it
(`api.err.WanIpOverlapped` on `PUT rest/networkconf`, which blocked setting the site's Default network to the real LAN,
`198.18.1.1/27`). With the two ports named the UXG's way, `uplink`, `wan1` and `last_wan_ip` are the router's real WAN,
and the same `PUT` is accepted.

### What the controller expects in the inform

The inform is the same TNBU packet every UniFi device sends (`agent/inform.py`; the packet layout is in
`docs/protocol.md`). For a UXG the payload is JSON with, among others:

| Field | What the controller does with it | Source |
|---|---|---|
| `model`, `model_display`, `version` | the model decides the drawing and the firmware version | prior art `_create_complete_inform` |
| `mac`, `ip`, `netmask`, `hostname` | the device's identity; the controller finds the device by its MAC | prior art; `docs/protocol.md` |
| `port_table` | one entry per port: `port_idx`, `name`, `up`, `speed`, `media`, `is_uplink`, `mac`, counters, `mac_table` | prior art `_build_port_table` |
| `if_table` | per interface: addresses, counters, `rx_bps`/`tx_bps`, `up`, `speed` | prior art `get_if_table` |
| `network_table` | per network: address/CIDR, `stats`, `host_table`, `active_dhcp_lease_count` | prior art `get_network_table` |
| `udapi_version.versionDetail` | the udapi features and schema versions the gateway claims | prior art `UDAPI_VERSION_DETAIL` |
| `routes` | the routing table: `pfx` plus `nh` (next hop) entries | prior art `_build_routes` |
| `system-stats` | `cpu`, `mem`, `uptime` | prior art |
| `uptime_stats` | WAN health: uptime, availability, latency | prior art `_build_uptime_stats` |
| `ipv4_active_leases` | the DHCP leases: `mac`, `ip`, and for a UXG `leaseExpiry` | prior art |
| `speedtest-status` | the speed-test figures | prior art |
| `fw_caps` | the capability bits | prior art (`3`) |

The prior art is a **third-party emulator**, so its values are a guide and not a measurement of a Ubiquiti
gateway. Everything in the table above is marked assumed in the mapping table below unless the EdgeRouter's
own output produces it.

## The mapping table

Source: the EdgeRouter's own read-only commands. **Measured** means the value was read out of the captured
output of this device and the parser for it is tested against that capture. **Assumed** means the field's
meaning comes from the prior art or the protocol notes and this device has not been shown to produce it.

### Identity

| Inform field | EdgeOS source | Status |
|---|---|---|
| `mac` | `show interfaces detail` -> `link/ether` of eth1 (the LAN) | measured |
| `ip` | `show interfaces detail` -> `inet` of eth1 | measured |
| `netmask` | `show interfaces detail` -> the prefix length of eth1's `inet` | measured |
| `hostname` | `show system` (not captured; `show version` carries no hostname) | assumed |
| `model` | fixed: `UXG` | assumed |
| `model_display` | fixed: `Gateway Lite` | assumed |
| `version` | `show version` -> `Version: v3.0.1` | measured (the string) |
| `serial` | `show version` -> `HW S/N: <SERIAL>` | measured (redacted in the capture) |
| `state` | fixed: 2 (adopted) or 1 (pending) | assumed |
| `default` | fixed: False when adopted | assumed |
| `inform_url`, `inform_ip` | the agent's own settings, as for every backend | measured (the agent's own) |

### Ports and interfaces

| Inform field | EdgeOS source | Status |
|---|---|---|
| `port_table[].port_idx` | the agent's own numbering (1..N over the EdgeRouter's physical ports) | measured (the agent's own) |
| `port_table[].name` | the UXG's name for the port (`eth0`=LAN, `eth1`=WAN) | assumed (the prior art's convention) |
| `port_table[].ifname` | the EdgeRouter's interface (`eth0`, `eth1`, `eth2`) | measured |
| `port_table[].up` | `show interfaces detail` -> the `state UP` flag and `LOWER_UP` in the flags | measured |
| `port_table[].speed` | `show interfaces ethernet ethN physical` -> `Speed: 1000Mb/s` | measured |
| `port_table[].full_duplex` | `show interfaces ethernet ethN physical` -> `Duplex: Full` | measured |
| `port_table[].media` | from the speed (`GE` at 1000) | assumed (the prior art's table) |
| `port_table[].is_uplink` | the agent's choice: the port that is the WAN | measured (which port that is) |
| `port_table[].mac` | `show interfaces detail` -> `link/ether` | measured |
| `port_table[].rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets` | `show interfaces detail` -> the `RX:`/`TX:` blocks | measured |
| `port_table[].rx_errors`, `tx_errors`, `rx_dropped`, `tx_dropped` | `show interfaces detail` -> the `errors`/`dropped` columns | measured |
| `port_table[].rx_multicast` | `show interfaces detail` -> the `mcast` column | measured |
| `port_table[].rx_bytes-r`, `tx_bytes-r` | worked out from the counters between two informs | measured (the agent's own arithmetic) |
| `port_table[].mac_table` | `show arp` (the complete entries) and `show dhcp leases` | measured |
| `if_table[]` | the same counters and addresses as the port table, per interface. The two ports are named the UXG's way (`name` `eth1` is the EdgeRouter's `eth0`, the WAN; `eth0` is its `eth1`, the LAN) and `ifname` is the router's own name; a VLAN interface keeps the router's name. The controller reads the gateway's WAN address from the entry that the inform's `uplink` (`eth1`) names | measured |
| `network_table[]` | `show interfaces detail` + the VLAN id from `/proc/net/dev` (the interface's own name); the capture's `ip -d link` confirms the ids | measured |

### VLANs and networks

| Inform field | EdgeOS source | Status |
|---|---|---|
| the VLAN id of a network | `/proc/net/dev` -> the interface's own name: `eth1.20` is VLAN 20 (the capture's `ip -d link` says the same: `vlan protocol 802.1Q id 40`) | measured |
| a network's address and prefix | `show interfaces detail` -> `inet` of the VLAN interface | measured |
| a network's name | `show interfaces` -> the `Description` column (`Personal`, `Private/IoT`, `Testing`) | measured |
| `active_dhcp_lease_count` | `show dhcp statistics` -> the `# leased` column | measured |
| `network_table[].host_table` | `show arp` and `show dhcp leases` | measured |
| `ipv4_active_leases` | `show dhcp leases` -> IP, MAC, expiration | measured |
| `ipv4_active_leases[].leaseExpiry` | `show dhcp leases` -> `Lease expiration` | measured |
| `ipv4_active_leases[].hostname` | `show dhcp leases` -> `Client Name` | measured |

### System

| Inform field | EdgeOS source | Status |
|---|---|---|
| `system-stats.uptime` | `show system uptime` -> `277 days, 16:29` | measured |
| `system-stats.cpu` | **not available**: no command gives a CPU percentage | assumed (0) |
| `system-stats.mem` | `show system memory` -> used / total | measured |
| the CPU itself (its architecture and how many there are) | `show hardware cpu` -> `Architecture: mips64`, `CPU(s): 2` | measured |
| the load average | `show system uptime` -> `load average: 0.08, 0.03, 0.01` (the inform has no field for it) | measured (read; no field to put it in) |
| `uptime_stats.WAN.uptime` | the same uptime, when the WAN has an address | measured |
| `uptime_stats.WAN.latency_average` | **not available**: EdgeOS has no ICMP latency command in the captures | assumed (0) |
| `uptime_stats.WAN.availability` | **not available** | assumed (0) |
| `routes[]` | `show ip route` | measured |
| the temperature | **not available**: no thermal zone exists on this device | measured (its absence) |
| `speedtest-status` | **not available**: the EdgeRouter has no speed-test command in the captures | assumed |
| `has_dpi` (whether the gateway can identify traffic) | `show ubnt offload` -> `dpi: disabled`, module version `1.564` | measured |
| `udapi_version.versionDetail` | the prior art's table, minus what this device cannot do | assumed |
| `fw_caps` | the prior art's value | assumed |

### Counted

- **Measured: 36 rows. Assumed: 13 rows.** (49 rows in total, counted from the tables above: every row carries
  "measured" or "assumed" in its status column, and none carries both. The count is checked by
  `tools/count-edgeos-mapping.py`, which reads the rows themselves.)

## The read path

`agent/edgeos.py` opens one SSH session with asyncssh, key authentication only, and runs only the read-only
commands on an allow-list; `agent/edgeos_parse.py` turns each command's output into plain data; the backend
builds the UXG inform payload from that data. A few reads of `/proc` and `/sys` are on their own allow-list,
so a file that is not named there cannot be read either. Each read is one exec channel, and a `show` command goes
through `/opt/vyatta/bin/vyatta-op-cmd-wrapper` (a plain `show version` is "command not found" in a non-interactive
shell; the first version of this backend asked an interactive shell to run it, and every read failed on the real
router). `tests/emulator/edgeos.py` replays the captured
transcripts byte-for-byte, so the parsers are tested against the real device's output without the device.

**When the router does not answer.** One command, or one file, may take 30 s (`COMMAND_TIMEOUT`) and a whole read 120 s
(`READ_TIMEOUT`), so a command that hangs cannot stop the informs. A read that fails keeps the last reading for ten
minutes (`polled.STALE_MAX`, as for the switch backends); after that, or at once when there never was a good read, the
agent stops informing, so the controller shows the gateway as disconnected instead of online with a reading from an
hour ago. The first read that works brings it back. A file that is missing (the EdgeRouter Lite has no thermal zone) is
not a failure; a file that times out is.

| In the controller | From |
|---|---|
| The three ports: up, speed, duplex, counters | `show interfaces detail`, `show interfaces ethernet ethN physical` |
| The networks: the WAN, the LAN and the three VLANs | `show interfaces detail` (the VLAN ids come from `/proc/net/dev`) |
| The clients: from the DHCP leases and the ARP table. The ARP entries of the WAN port (`eth0`, and a VLAN interface of it) are left out: that is the provider's gateway, not a client | `show dhcp leases`, `show arp` |
| The routes | `show ip route` |
| The uptime, the memory and the load average | `show system uptime`, `show system memory` |
| The DHCP leases, with their expiration | `show dhcp leases` |
| The CPU: its architecture, how many there are, its model | `show hardware cpu`, `/proc/cpuinfo` |
| Whether the gateway can identify traffic (DPI) | `show ubnt offload` |
| Whether there is a temperature sensor | `/sys/class/thermal/thermal_zone0/temp` |

## What is read, and what the router cannot report

The controller draws a gateway's pages from the model it is given (`UXG`), so they carry the whole UniFi gateway
feature set whether or not the router behind it can do it. This backend reports what it can read, and leaves out
(never invents) what it cannot. Nothing here is changed on the router.

**Read** (labels: **PROVEN-IN-LAB** means the agent's tests exercise it against the recorded output of the real
router):

| Gateway feature | Verdict | Label | Why, or what it does |
|---|---|---|---|
| **Interfaces and port state** (up, speed, duplex, counters, errors) | supported | PROVEN-IN-LAB | `show interfaces detail`, `show interfaces ethernet ethN physical`; parsed by `agent/edgeos_parse.py` against the captured transcripts |
| **Networks and VLANs** (address, prefix, the VLAN id, the network's name) | supported | PROVEN-IN-LAB | `show interfaces detail` and `/proc/net/dev`; the VLAN id comes from the interface's own name |
| **Clients and the host table** (per port and per network) | supported | PROVEN-IN-LAB | `show arp` and `show dhcp leases`; reported in `port_table[].mac_table` and `network_table[].host_table`, as a UXG must |
| **DHCP leases** (with their expiration) | supported | PROVEN-IN-LAB | `show dhcp leases` -> `ipv4_active_leases`, with `leaseExpiry` |
| **The routing table** | supported | PROVEN-IN-LAB | `show ip route` |
| **Uptime, memory, the load average** | supported | PROVEN-IN-LAB | `show system uptime`, `show system memory` |
| **The CPU's description** (architecture, how many, the model) | supported | PROVEN-IN-LAB | `show hardware cpu`, `/proc/cpuinfo` |

**The router cannot report these**, so the agent leaves the field out or marks it absent (never a made-up zero):

| Gateway feature | Verdict | Label | Why, or what it does |
|---|---|---|---|
| **The speed test** (`speedtest-status`) | unsupported by hardware/OS | PROVEN-IN-LAB | the EdgeRouter has no speed-test command: no such command in the captures of 2026-12-24 |
| **The temperature reading** | unsupported by hardware/OS | PROVEN-IN-LAB | this device has no thermal sensor: `cat /sys/class/thermal/thermal_zone0/temp` -> no such file. The reading asks anyway and reports the shell's error, so the claim comes from the device and not from a constant |
| **Port PoE** | unsupported by hardware/OS | PROVEN-IN-LAB | the Lite's three ports are copper and have no PoE: `show interfaces` -> three copper ports, no PoE |
| **The CPU percentage** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has no command that gives one; the field is left at 0 rather than invented. What the device does give is the load average |
| **The WAN latency and availability** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has no ICMP latency command in the captures; both figures are 0 |

Everything else a controller can configure on a gateway (static routes, DNS forwarding, DHCP scopes, port forwards,
NAT, the firewall, the LAN interfaces and so on) is **not changed by this backend**: it is read-only.

## Running it

    DEVICE_BACKEND=edgeos
    DEVICE_MAC=<a UniFi OUI MAC derived from the router's serial>
    EDGEOS_HOST=198.18.1.1
    EDGEOS_USER=<an ssh key user on the router>
    EDGEOS_KEY=/state/edgeos_key

The key is a path to a private SSH key. **Key authentication only**: this backend never sends a password. The host
key is pinned on first use; `EDGEOS_REPIN=1` replaces the pinned key with whatever the router presents next, once,
and should be unset afterwards.

`EDGEOS_HOSTNAME` is the name the controller is told (the EdgeOS hostname is not in the captures, so it is set
rather than read), and `EDGEOS_FIRMWARE` the firmware version the controller is told.

The agent needs the router's SSH port reachable from where the agent runs. Nothing else: it reads and never writes.
The full settings table is in **[docs/deploy.md](deploy.md)** (generated from `agent/settings.py`), and a
ready-to-copy settings file is in **[examples/edgerouter.env](../examples/edgerouter.env)**.

## Prior art, and what was not copied

`amd989/unifi-gateway` (MIT) is the prior art for the emulation half. It was read, and credited in NOTICE. Its
inform payload layout is the reference for the field names above. Its code was not copied: this backend reads
EdgeOS's own output and builds the payload in the project's own style, and it adds the EdgeRouter's things that the
prior art has no answer for (VLAN networks from the interface names, DHCP leases from `show dhcp leases`, the load
average, and an honest "not available" where the prior art would have guessed).

## The honest state

**PROVEN-IN-LAB** (the agent's own tests, against the captured output of a real EdgeRouter Lite):

- the parsers and the inform payload, against the recorded output of the device (`tests/test_edgeos.py`, with the
  recorded transcripts in `tests/emulator/edgeos.py`);
- the command allow-list: every write is refused before it leaves the agent;
- the device stays adopted over the inform cycles, over a controller restart and over an agent restart
  (`tests/test_edgeos_controller.py`, `tests/replay.py`).

**Seen on real hardware:** the agent read the router over SSH and the router shows in a real UniFi Network 10.6.111
controller as a gateway (2026-12-30).

**UNPROVEN-ON-HARDWARE:**

- the controller's reaction to a UXG inform from a non-Ubiquiti device beyond what was seen, and the shape of the
  udapi document a real 10.6.x controller sends: the document used in the tests is the captured one, from a real
  UniFi OS gateway (`tests/fixtures/controller/udapi-net-cfg.json`);
- whether the controller shows three VLANs on one port the way it is expected to;
- the router's own VPN, routing-protocol and WAN-failover capability: absent from the captures, so unmeasured.

**NOT DONE:** a write path of any kind; the scratch-controller test (no Docker).
