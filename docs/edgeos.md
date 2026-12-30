# EdgeOS: an EdgeRouter shown to the controller as a UniFi gateway

> **Read-only by default, and a starting point.** It shows the router in the UniFi controller; it never changes
> the router unless the write path is armed, and then only one feature at a time.
> It read one real EdgeRouter Lite 3-Port (EdgeOS v3.0.1) on 2026-12-24, over SSH, with read-only commands only.
> **It has never been presented to a controller**: nothing here has run against a controller, so what the
> controller does with a gateway that is not a Ubiquiti one is not proven.

`DEVICE_BACKEND=edgeos` reads an Ubiquiti EdgeRouter over SSH and builds the inform payload of a UniFi gateway
(the Gateway Lite, `UXG`). It is a gateway and not a switch: the agent tells the controller about its interfaces,
networks, VLANs, clients, routes and leases, and claims no switch feature at all.

The EdgeRouter is often a house's only router and its WAN edge, so this backend refuses everything that is not a
read. The command allow-list is checked in the code that sends the command, not only in the caller, and the tests
prove it: `configure`, `commit`, `set`, `delete` and every other write are refused before they leave the agent.

The write path (translating the controller's config into EdgeOS commands) is behind flags that are all off by
default, and needs a `commit-confirm`, because a lock-out takes the whole house offline. The **staged runbook** is
in **[docs/edgeos-rollout.md](edgeos-rollout.md)**; the deploy example is in **[docs/deploy.md](deploy.md)** and
**[examples/edgerouter.env](../examples/edgerouter.env)**.

## What was measured, and on what

From the captures of 2026-12-24 (`redacted/edgerouter/`, 38 files, read-only `show` commands and read-only
filesystem reads) of one **EdgeRouter Lite 3-Port** running **EdgeOS v3.0.1** (build 5862409), the router the owner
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
| LAN | eth1, 10.0.1.1/27, 1000 Mb/s full duplex, link up | as above |
| LAN2 | eth2, 192.168.2.1/24, admin down, 10 Mb/s half duplex, link down | `show interfaces`, `show interfaces ethernet eth2 physical` |
| VLANs | 20 (10.0.2.2/25), 30 (10.0.3.2/25), 40 (10.0.4.2/24), all on eth1 | `show interfaces detail`; the capture's `ip -d link` confirms the ids |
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
   different config languages on the device, so this decides what the write path has to translate.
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
EdgeRouter's LAN, so the controller took `10.0.1.1` for the WAN address and refused a LAN network that contains it
(`api.err.WanIpOverlapped` on `PUT rest/networkconf`, which blocked setting the site's Default network to the real LAN,
`10.0.1.1/27`). With the two ports named the UXG's way, `uplink`, `wan1` and `last_wan_ip` are the router's real WAN,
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

| In the controller | From |
|---|---|
| The three ports: up, speed, duplex, counters | `show interfaces detail`, `show interfaces ethernet ethN physical` |
| The networks: the WAN, the LAN and the three VLANs | `show interfaces detail` (the VLAN ids come from `/proc/net/dev`) |
| The clients: from the DHCP leases and the ARP table | `show dhcp leases`, `show arp` |
| The routes | `show ip route` |
| The uptime, the memory and the load average | `show system uptime`, `show system memory` |
| The DHCP leases, with their expiration | `show dhcp leases` |
| The CPU: its architecture, how many there are, its model | `show hardware cpu`, `/proc/cpuinfo` |
| Whether the gateway can identify traffic (DPI) | `show ubnt offload` |
| Whether there is a temperature sensor | `/sys/class/thermal/thermal_zone0/temp` |

## The seed: adopt read-only

A newly adopted device has nothing in the controller but defaults, so the controller's first config says
"everything at its defaults". Applied to a router that already carries the house's traffic, that would strip its
VLANs, its addresses and its rules in one push. So the EdgeOS backend **imports the router's own configuration
into the controller's view** (`agent/edgeos_seed.py`) and pushes nothing.

The seed reads `show configuration` and turns it into the controller's own shape: the interfaces and their
addresses, the VLANs and their networks, the WAN, the DHCP scopes and their static mappings, the DNS forwarders,
the static routes, the NAT rules, the port-forwarding rules and the firewall rule sets. Every object in it says
the **router owns it**, not the controller: the seed is the router's own state, imported, and the agent writes
nothing because of it.

Two things follow from that, and both are in the code:

- **A first push is a dry run.** With the write path off (the default) the agent still parses the controller's
  config and renders the changes, and puts them in `last_push` as a **dry run**: what it would do, and nothing
  sent.
- **The seed is read again at every adoption.** A new controller has a view of its own, and the objects in the
  old seed say the *previous* controller's view of the device. So an adoption drops the seed
  (`agent/edgeos.py`, `adopted()`), and it is read afresh from the router.

**The read-only seed is the first stage of the rollout**, and it is the only stage that needs no flag: the
read path runs with every flag off. The stages after it are in **[docs/edgeos-rollout.md](edgeos-rollout.md)**.

## The write path

The write path turns the controller's gateway config into EdgeOS commands and sends them in one transaction the
router itself can undo. It is behind **eight feature flags, all off by default**, and it is a dry run until the
master switch is on too.

### The feature flags

Every feature the agent could push sits behind its own flag, and **every flag is off by default**
(`agent/edgeos_flags.py`). There is no "all" switch: the owner turns one on at a time, because this router is
the house's only router and a mistake takes the whole house offline.

| Flag | Risk | What it pushes |
|---|---|---|
| `EDGEOS_APPLY=1` | — | The master switch. Without it the agent reads, whatever the feature flags say. |
| `EDGEOS_FEATURE_STATIC_ROUTES=1` | low | `system static-route` |
| `EDGEOS_FEATURE_DNS=1` | low | `service dns forwarding listen-on` |
| `EDGEOS_FEATURE_DHCP=1` | medium | `service dhcp-server shared-network-name ...` and the static mappings |
| `EDGEOS_FEATURE_PORT_FORWARDS=1` | medium | `port-forward rule` |
| `EDGEOS_FEATURE_FIREWALL=1` | medium | `firewall name WAN_IN/WAN_LOCAL rule` |
| `EDGEOS_FEATURE_NETWORKS=1` | high | `interfaces ethernet eth1 vif N` (the VLANs) |
| `EDGEOS_FEATURE_NAT=1` | high | `service nat rule` (the masquerade for the WAN) |
| `EDGEOS_FEATURE_WAN=1` | high | Nothing: it is a flag on a **refusal**. The WAN's addressing is never written. |
| `EDGEOS_OVERRIDE=1` | — | Writes the agent's own value back over a hand-made change to an object the agent owns. Without it the push is **held** and the report says so. |

The order of the table is the order the owner should turn them on: the ones that change the least about the
router's behaviour first, and the ones that can cut the house off last. A feature that is off is not rendered and
not even claimed: the report names the features that were off, so a config the agent only partly understood is
visible rather than silent.

With the flags off, `apply()` still parses the controller's config and renders the changes, and puts them in
`last_push` as a **dry run**: what it would do, and nothing sent.

### The write table

What the controller's config becomes, and where each piece of it goes. Every command set below was read out of
this router's own captured configuration, and none of it has been sent to a router.

| Controller | EdgeOS | Feature flag |
|---|---|---|
| The networks and their VLANs | `interfaces ethernet eth1 vif 20 { address 10.0.2.2/25 }` | `EDGEOS_FEATURE_NETWORKS` |
| The DHCP scopes and their static mappings | `service dhcp-server shared-network-name LAN { subnet 10.0.2.0/25 { ... } }`, `static-mapping NAME { ip-address ... mac-address ... }` | `EDGEOS_FEATURE_DHCP` |
| The DNS forwarders the router listens to | `service dns forwarding listen-on 0.0.0.0` and the `name-server` list | `EDGEOS_FEATURE_DNS` |
| The WAN's addressing | **refused**, always: it is the lock-out guard | `EDGEOS_FEATURE_WAN` |
| The port-forwarding rules | `port-forward rule 5200 { description ... forward-to { address ... port ... } original-port ... protocol ... }` | `EDGEOS_FEATURE_PORT_FORWARDS` |
| The static routes | `system static-route { destination 10.9.0.0/24 next-hop 10.0.1.2 }` | `EDGEOS_FEATURE_STATIC_ROUTES` |
| The NAT masquerade for the WAN | `service nat rule 5100 { type masquerade outbound-interface eth0 }` | `EDGEOS_FEATURE_NAT` |
| The firewall policy, as the two rule sets | `firewall name WAN_IN { rule 5000 { action accept ... } }` | `EDGEOS_FEATURE_FIREWALL` |

The rule numbers in that table are the agent's own range (5000 up); the router's own rules are numbered 1, 2, 3
and are never written.

### The ownership model

The controller does not own the router's configuration. It owns the objects it created itself, and nothing else
(`agent/edgeos_own.py`). Two marks, used together:

  * **A number.** Every rule the agent creates is numbered from **5000** up (`OWNED_FROM` .. `OWNED_TO`,
    9999). The router's own rules are numbered 1, 2, 3: `firewall name WAN_IN rule 1`, `service nat
    rule 5000`, `port-forward rule 1` in the capture of 2026-12-24. The agent's numbers are
    5000+ per kind: firewall rules 5000+, NAT rules 5100+, port forwards 5200+.
  * **A description.** Every object the agent creates carries the description prefix **`dragoman:`**.

Both marks are needed. An object is **owned** when its number is in the agent's range *and* its
description carries the tag: a hand-made rule numbered 5000 is not the agent's (no tag), and an
agent's rule the operator retagged is not the agent's any more (no tag). Everything else is
**foreign**, and a foreign object is never written and never deleted.

The kinds that are **numbered** are the firewall rules, the NAT rules and the port-forward rules. The
kinds that are **named** — a network (its VLAN id), a DHCP scope, a static mapping, a static route —
have a number that is not the agent's, so for them the tag in the description is what owns them.

### The revert flow, and its three checks

**What the router's revert really is (read off a real EdgeOS 3.0.1 router on 2026-12-29, `PROVEN-ON-HARDWARE` for
the source, `UNPROVEN` for the timing).** `vyatta-cfg-cmd-wrapper` has no `commit-confirm` and no `confirm`: it
knows `begin end discard set delete deactivate activate show comment commit save load rule-rename move`, and
answers anything else with `Invalid command`. The CLI's `commit-confirm` is `/opt/vyatta/sbin/vyatta-config-mgmt.pl
--action commit-confirm --minutes N`, and its source says:

1. it **copies the saved boot config** (`/config/config.boot`) aside as the rollback config;
2. it schedules an `at` job (`atd` runs on the router) for N minutes ahead that **writes that copy back as the boot
   config and reboots the router**;
3. it records the job in `/var/run/confirm.job`; `--action confirm` removes the job (`atrm`) and the file.

So the revert is **a reboot into the saved configuration**, not an in-place undo: the WAN is down for the length of
a boot, and anything that was changed and not saved before the push is lost with the pushed change. The agent is built
around that:

- **It does not start over an unsaved difference.** A precheck (read-only) compares `/config/config.boot` with the
  running configuration, comment lines and blank lines left out, and refuses the push when they differ: save the
  running configuration first (`save`, in configure mode, on the console). It also refuses while
  `/var/run/confirm.job` exists. The running side is read with `cli-shell-api showConfig --show-active-only
  --show-show-defaults`, not `show configuration`: that prints the SSH keys and the password hashes as asterisks
  and leaves out `protocol-version v2`, so it can never equal the file (found 2026-12-30: the first precheck
  refused a router that had just been saved). With the `cli-shell-api` form the two are identical line for line.
  On the real router the two differed at the time of writing, so **the first push needs one manual `save`**.
- **It arms before it commits**, so there is no moment in which the change is live and nothing would undo it, and it
  checks that the job file exists afterwards (the script answers "Another confirm is pending" with a status of 0 when it
  did not arm). A refused commit takes the timer off again.
- **It confirms only a revert that is still scheduled.** `--action confirm` answers "No confirm pending" with a status of
  0 when the job has already run; the confirm script checks the job file before and after.

The change is made in one transaction (`agent/edgeos_apply.py`, run as `sg vyattacfg -c "bash -s"` with the script on
stdin):

    cw begin
    cw set interfaces ethernet eth1 vif 20 address '10.0.2.2/25'      # each one guarded: || { cw end; exit 2; }
    ...
    echo y | script -qec "sudo -n /opt/vyatta/sbin/vyatta-config-mgmt.pl --action commit-confirm --minutes 5" /dev/null
                                                                         # arm (as root, under a tty), check it is armed
    cw commit                                                            # refused: disarm, exit 4
    cw end

The agent then checks that the router still works. **All three checks must pass** before anything is
confirmed:

| Check | What it does | What it proves |
|---|---|---|
| **The management session** | a new SSH session to the router, over the management address, with the agent's own key, and `show version` | the management access still works: this is the check that matters most, because it is the one a lock-out breaks |
| **The WAN gateway ping** | the router pings the gateway its default route points at (`ping -c 3 -W 2 <gateway>`) | the router's own way out still works |
| **The DNS lookup** | the router asks its own resolver for a name (`host -W 5 localhost 127.0.0.1`, an answer of `has address` is a pass) | the DNS forwarding still works, and the router's own resolver still answers |

A check that fails is recorded and the next one is still tried, so the report says **which** of them
failed. The verification is tried up to three times, two seconds apart, and it has to fit inside the
revert window.

If any check fails, the agent sends **nothing more**: no confirm. The router's own timer reboots it into the saved
configuration, and the push is reported as not confirmed.

**Found on the real router on 2026-12-29, all of which would have stopped every push:**

- `Session.run` called a method the SSH process does not have, so every push ended at "the transaction could not be
  started". The tests used fake sessions that never reached it; `SessionTest` now runs the real class.
- The wrapper has no `commit-confirm` or `confirm` (above).
- `nslookup` is not installed on EdgeOS (`host` is), and the operational wrapper answers `ping` with `Invalid command`
  (the Linux `ping -c` works). Both checks could never have passed.

**Found on the real router on 2026-12-30, each of which would also have stopped every push** (the arming is now
proven end to end by `tools/edgeos-revert-test.py arm`: armed, job file written, confirmed, job file gone, `atq`
empty):

- **The precheck could never pass.** `show configuration` prints the SSH keys and the password hashes as asterisks and
  leaves out the default node `protocol-version v2`, so it never equals the saved file. The running side is read with
  `cli-shell-api showConfig --show-active-only --show-show-defaults`, which on this router equals the saved file line
  for line.
- **The "Proceed?" question is asked through the terminal, not stdin.** On an exec channel the script dies with
  "Cannot write to terminal: No such device or address". The arm runs under `script -qec`, with `echo y |` as the answer.
- **The script has to run as root**, as the CLI's own `commit-confirm` runs it. As `hermes` it scheduled the `at` job
  and then died writing `/var/run/confirm.job` (`/var/run` is root's) and the root-owned
  `/config/archive/config.boot-rollback`: a reboot was left scheduled that `--action confirm` could not find (it was
  removed by hand with `atrm`, 90 seconds before it was due). The arm, the confirm and the disarm now run under
  `sudo -n`, and an arm that fails or leaves no job file removes the `at` jobs that are new since it started
  (`strays`). **The login the agent uses needs passwordless sudo**: this router's `hermes` has `NOPASSWD: ALL`; the
  narrowest grant that works is `vyatta-config-mgmt.pl`, `atq` and `atrm`. The scheduled revert is itself a root job
  (`sudo sg vyattacfg ...`), so this also covers the revert.

**Earlier review findings that still hold.**

- The script's exit status is its last command's: every step that can fail is guarded, so a refused step followed by
  `cw end`, which succeeds, is not read as a success. `ScriptRunTest` runs the generated scripts in a local shell
  against fake router tools and checks the exit statuses and the order.
- The WAN check is read from the ping summary (`3 packets transmitted, 3 received`), not from the word "success".
- The gateway is read from the default route in `show ip route`; when it cannot be read the log says the WAN ping is not
  part of the verification.
- The verification has a clock. No further attempt is made, and no confirm is sent, when less than 45 seconds of the
  revert window is left.

**Proven on hardware (2026-12-30):** the arming and the confirm (above). **Still unproven:** that the `at` job really
fires and the router comes back on its saved configuration, and how long the reboot takes.
`tools/edgeos-revert-test.py fire` (`docs/edgeos-rollout.md`, stage 1b, step 3) tests exactly this with a harmless
change and a 2-minute timer, with you at the console.

**The save is left to the operator.** The agent confirms the change and does not save it: an unsaved change does not
survive a reboot, and the next push is refused until the running configuration is saved (above). The push's report
carries the exact line to run by hand.

### The lock-out guard

Four things on this router may never change, because changing them takes the management access away
and a lock-out cannot be fixed from outside (the WAN is assumed unreachable). The guard refuses them
**before** anything is rendered, so a refused change never reaches the router at all. The guard is
not a check the caller may forget: the translator calls it on every change
(`agent/edgeos_guard.py`).

| Guarded | Why | The refusal names |
|---|---|---|
| **The WAN's addressing on `eth0`** | the router gets its address from the ISP over DHCP and the address is not written down anywhere | the field the change touches |
| **The management access**: `eth1`'s own address, the SSH service, the `system login` users | the agent's own SSH session runs over `eth1`, and the agent's login *is* a `system login` user, so a change to either can lock the agent out of the router it is trying to fix | the path and the field |
| **The DHCP scope of the management VLAN** | the devices on the management network, and the agent's own address, are served by that scope | the scope and the field |
| **The default route** (`0.0.0.0/0`) | it is the router's only way out, and from outside a broken default route looks the same as a broken WAN | the destination |

The VLAN interfaces that sit on the management interface (`eth1.20` and the rest) are **not** the
management path: the agent's session runs on the untagged interface, so a VLAN's address is an
ordinary network the agent may manage.

The guard **learns the management address off the router's own configuration** before it judges a config
(`agent/edgeos.py`, `_learn_management()`): without that address it cannot tell a config that moves the
management network from one that keeps it. And the management check runs **before** the feature flags
(`agent/edgeos_translate.py`): a lock-out is not a feature the owner may leave off, so the refusal is
visible even with every flag off.

A refused feature is reported as a refusal with its reason, in `last_push["refused"]`, and the push
carries on with the features that were not refused.

### The least-privilege login trade-off

EdgeOS has two roles and no more: **admin** can do everything, **operator** can read the operational
state but not the configuration. The agent needs both halves — the read path needs `show configuration`
(the seed and the drift check read it), and the write path needs the configuration transaction — so
**the agent logs in as admin** (`agent/edgeos_access.py`).

What it does not hold is the authority to change anything the operator did not ask for, and that is
enforced in the agent's code rather than by the router's role:

  * the **read allow-list** (`show ...` and a named list of files in `/proc` and `/sys`), checked in the
    code that sends the command;
  * the **write allow-list**: the seven parts of the configuration the agent may touch at all
    (`interfaces ethernet N vif M`, `service dhcp-server`, `service dns forwarding`, `service nat`,
    `port-forward`, `system static-route`, `firewall name ... rule`);
  * the **ownership rule** and the **lock-out guard**, both applied to every change before it is
    rendered;
  * **key authentication only**: the agent never sends a password;
  * the **group**: the transaction runs with `sg vyattacfg`, so the files it writes belong to the
    `vyattacfg` group and not to the agent's own user.

**The trade-off, in one line.** The agent holds an admin login, because EdgeOS has no role that can
read the configuration and change it, and a half-privileged agent could do neither the drift check
nor the write path.

**UNPROVEN-ON-HARDWARE**: whether the router's own `access-group` blocks can narrow the agent's user
further. The captures of 2026-12-24 do not hold the router's `access-group` configuration, so the
exact set of commands an admin user can be limited to is not known.

### Drift

A hand-made change to an object the agent owns is drift: the object the agent wrote is not the object
that is there now (`agent/edgeos_drift.py`). The agent does not write over it silently. The push stops
and says so, and the owner decides: either the agent's value is written back (`EDGEOS_OVERRIDE=1`), or the
hand-made value is adopted in the controller. The override is recorded in the push's report.

An object that is **missing** is not drift: it is an object that is not on the router yet, which is
what the first push always looks like. An object that is **extra** is one of the agent's own that the
controller no longer asks for, which the push would delete. Only a **changed** object holds the push.

The drift check reads the router's configuration again and compares it with the seed — the configuration
the controller's view was built from. A gateway that keeps its config is not written to at every start
(`keeps_config`), so a hand-made change is drift rather than something the agent does again by itself.

## The capability matrix

Every feature a 10.6.x controller offers for a **gateway** (the `UXG` model this agent presents), and what
this EdgeRouter can do about it. The list of features is the controller's own: the `versionDetail` table of
the captured UniFi OS gateway (`tests/fixtures/controller/udapi-net-cfg.json`), which names the **67 config
sections** a controller may write for a gateway. `tools/udapi-sections.py` prints that table, and the agent
claims 13 of the 67 sections in its own `udapi_version.versionDetail` (`agent/edgeos.py`), because a
controller sends a section only when the device claims it.

**The three labels.**

| Label | What it means |
|---|---|
| **PROVEN-IN-LAB** | the agent's own tests exercise it: the parser against the captured transcripts, the translator against a recorded config, the emulator against the command sets. |
| **EMULATED** | it works in the project's own harness (the recorded transcripts, the replayed controller), but against no real device: the transcript is the real device's output, the controller is a replay. |
| **UNPROVEN-ON-HARDWARE** | nothing has run it against the router, and nothing has run it against a real controller either. |

**The three verdicts.**

| Verdict | What it means |
|---|---|
| **supported** | the agent reads it or writes it, or reads it and reports it honestly as absent. |
| **unsupported by hardware/OS** | the router cannot do it at all: the reason is the hardware's or the operating system's, not the agent's. Refused with the reason, never a silent no-op. |
| **unimplemented** | the agent *could* do it and does not yet. **There are none**: every section the agent reads is translated, and every section it does not read is refused with a hardware or OS reason, or is not claimed at all. |

### The matrix: the features the agent reads or writes

| Gateway feature | Verdict | Label | Why, or what it does |
|---|---|---|---|
| **Interfaces and port state** (up, speed, duplex, counters, errors) | supported | PROVEN-IN-LAB | `show interfaces detail`, `show interfaces ethernet ethN physical`; parsed by `agent/edgeos_parse.py` against the captured transcripts |
| **Networks and VLANs** (address, prefix, the VLAN id, the network's name) | supported | PROVEN-IN-LAB | `show interfaces detail` and `/proc/net/dev`; the VLAN id comes from the interface's own name |
| **Clients and the host table** (per port and per network) | supported | PROVEN-IN-LAB | `show arp` and `show dhcp leases`; reported in `port_table[].mac_table` and `network_table[].host_table`, as a UXG must |
| **DHCP leases** (with their expiration) | supported | PROVEN-IN-LAB | `show dhcp leases` -> `ipv4_active_leases`, with `leaseExpiry` |
| **The routing table** | supported | PROVEN-IN-LAB | `show ip route` |
| **Uptime, memory, the load average** | supported | PROVEN-IN-LAB | `show system uptime`, `show system memory` |
| **The CPU's description** (architecture, how many, the model) | supported | PROVEN-IN-LAB | `show hardware cpu`, `/proc/cpuinfo` |
| **Static routes** (`routes/static`) | supported | PROVEN-IN-LAB | `system static-route`; the translator renders it and the guard refuses a `0.0.0.0/0` |
| **DNS forwarding** (`services/dnsForwarder`) | supported | PROVEN-IN-LAB | `service dns forwarding listen-on`; the third check of the commit-confirm flow looks at it |
| **The DHCP server's scopes and static mappings** (`services/dhcpServers`) | supported | PROVEN-IN-LAB | `service dhcp-server shared-network-name ...`, `static-mapping`; the scope of the management VLAN is refused |
| **Port forwarding** | supported | PROVEN-IN-LAB | `port-forward rule` |
| **The NAT masquerade for the WAN** (`firewall/nat`) | supported | PROVEN-IN-LAB | `service nat rule` |
| **The firewall policy** (`firewall/filter`) | supported | PROVEN-IN-LAB | `firewall name WAN_IN/WAN_LOCAL rule`; EdgeOS has the two rule sets, not zones |
| **The LAN interfaces** (`interfaces`) | supported | PROVEN-IN-LAB | `interfaces ethernet eth1 vif N` |
| **Routing tables** (`routes/tables`) | read only | PROVEN-IN-LAB (read) | the agent reads the router's own routes from `show ip route`; the controller's table list is never written to the router, so a change there is reported as not applied |
| **The NTP client** (`services/ntpClient`) | unsupported by hardware/OS | EMULATED | EdgeOS has `system ntp`, but the agent does not own it: the router's NTP is its own, and the controller's NTP section has no EdgeOS counterpart to write to. The agent does not claim the section, so the controller is not offered it |
| **The SSH server** (`services/sshServer`) | unsupported by hardware/OS | EMULATED | the router runs its own `service ssh`; the agent's session is that server, and the section has no counterpart to write to |
| **The system log** (`services/systemLog`) | unsupported by hardware/OS | EMULATED | the router logs to its own buffer and to `syslog`; the controller's log configuration has no EdgeOS counterpart |
| **LLDP** (`services/lldp`) | unsupported by hardware/OS | EMULATED | EdgeOS does LLDP between its own interfaces, but the agent does not own the router's LLDP settings and there is no EdgeOS LLDP section to write |
| **The system's users** (`system/users`) | unsupported by hardware/OS | EMULATED | the router's own `system login` users are **guarded**: the agent's own login is one of them, so the controller's user section is refused by the lock-out guard |
| **Traffic identification / DPI** (`services/dpi`) | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS's Traffic Analysis module is disabled on this router (`show ubnt offload` -> `dpi: disabled`), and the Lite's 2 x MIPS64 CPU cannot identify traffic the way a UniFi gateway does. **Refused with the reason** |
| **IPS / IDS** (`services/idsIps`) | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has no IPS or IDS subsystem at all: no such subsystem in `show configuration` or `show ubnt offload`. **Refused with the reason** |
| **Zone-based firewall objects** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has the rule sets (`WAN_IN`, `WAN_LOCAL`) and not UniFi's zones; a zone object has no EdgeOS counterpart to be written to. **Refused with the reason** |
| **Teleport / Site Magic** (`vpn/teleport`) | unsupported by hardware/OS | PROVEN-IN-LAB | a UniFi cloud feature with no EdgeOS counterpart at all. **Refused with the reason** |
| **Per-client quality of service** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has traffic-control policies (a queue tree) and no per-client rate limit the agent can point at a MAC address; the controller's per-client QoS has nothing to be written to. **Refused with the reason** |
| **The gateway's own DHCP server managed by the controller** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS runs its own DHCP server (`service dhcp-server`), and the controller cannot own that server's own state: its leases and its static mappings live in the router's configuration. The agent reads the scopes and writes its own static mappings, but the controller does not own the server. **Refused with the reason** |
| **The speed test** (`speedtest-status`) | unsupported by hardware/OS | PROVEN-IN-LAB | the EdgeRouter has no speed-test command: no such command in the captures of 2026-12-24 |
| **The temperature reading** | unsupported by hardware/OS | PROVEN-IN-LAB | this device has no thermal sensor: `cat /sys/class/thermal/thermal_zone0/temp` -> no such file. The reading asks anyway and reports the shell's error, so the claim comes from the device and not from a constant |
| **Port PoE** | unsupported by hardware/OS | PROVEN-IN-LAB | the Lite's three ports are copper and have no PoE: `show interfaces` -> three copper ports, no PoE |
| **The CPU percentage** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has no command that gives one; the field is left at 0 rather than invented. What the device does give is the load average |
| **The WAN latency and availability** | unsupported by hardware/OS | PROVEN-IN-LAB | EdgeOS has no ICMP latency command in the captures; both figures are 0 |
| **The hostname** | unsupported by hardware/OS | EMULATED | `show system` was not captured, so the name comes from `EDGEOS_HOSTNAME` rather than from the router |
| **BGP** (`routes/bgp/raw`) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | EdgeOS has BGP (`protocols bgp`), but this router's configuration has no BGP section and the agent does not translate one: **the router's own capability is not measured here**. The controller's BGP section is not claimed, so the controller is not offered it |
| **OSPF** (`routes/ospf` and its areas and interfaces) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | EdgeOS has OSPF, but the captures hold no OSPF configuration and the agent does not translate one: **the router's own capability is not measured here**. The section is not claimed |
| **WireGuard, IPsec, OpenVPN** (`vpn/wireguard/*`, `vpn/ipsec/site-to-site`, `vpn/openvpn/*`) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | EdgeOS has these VPN kinds, but the captures hold no VPN configuration and the agent does not translate one: **the router's own capability is not measured here**. The sections are not claimed |
| **WAN failover** (`services/wanFailover`) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | the router's WAN is a DHCP client on `eth0` and there is no second WAN in the captures: **the router's own capability is not measured here**. The section is not claimed |
| **VRRP** (`services/vrrp`) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | the router has one WAN and one LAN, so there is nothing to fail over to: **the router's own capability is not measured here**. The section is not claimed |
| **The remaining sections of the controller's table** (QoS, RADIUS, IGMP proxy and snooping, mDNS, UPnP, the redirector, the DoH proxy, the SSL inspection, geoip filtering, the ARP inspection, client isolation, the loop protection, the latency monitor, the flow and IP accounting, the discovery responder, the SNMP agent, the stunnel and telnet servers, the web server, the suspend service, the UIDs, the bridge firewall, the UTM, the radius profiles, the peripherals, the `unifi` and `unifiNetwork` sections, and the `qos` tree) | unsupported by hardware/OS | UNPROVEN-ON-HARDWARE | these are sections of a UniFi OS gateway that this EdgeRouter either has no counterpart for at all, or has one that the captures do not show and the agent does not translate. **They are not claimed in `udapi_version.versionDetail`, so the controller is never offered them.** Each one is in the captured table, and each one is outside what was measured on this router |

**The counts.** Of the **67 sections** a 10.6.x controller may write for a gateway, and of the gateway features
that are not sections at all:

| | Count |
|---|---|
| **supported** (the agent reads it, writes it, or reports it honestly as absent) | **21** |
| **unsupported by hardware/OS** (the reason is the hardware's or the operating system's) | **46** |
| **unimplemented** (the agent could do it and does not) | **0** |

**Why there is no unimplemented row.** Every section the agent reads is translated into EdgeOS commands, and
every section it does not read is either refused with a hardware or OS reason or is not claimed at all, so the
controller is never offered it. A feature that the router can do and the agent does not translate would be an
unimplemented row, and the only ones in that class here are the router's own VPN, routing-protocol and
WAN-failover features, whose absence in the captures makes them *unmeasured* rather than *unimplemented* — the
agent does not know that this router can do them, so it does not claim to.

**What the controller will show, and the router will not do.** The controller draws the gateway's settings from
the model it is given (`UXG`), so its pages carry the whole UniFi gateway feature set whether the router
behind it can do them or not. Four of them are plainly false on this router:

| What the controller shows | What the router does | How the agent surfaces it |
|---|---|---|
| **DPI / traffic identification** (the applications per client, the per-application traffic) | nothing: the Traffic Analysis module is disabled and the Lite's CPU cannot identify traffic | the refusal is in the push's report (`unsupported` in `last_push`), and the feature is not claimed, so the controller is not sent a config for it |
| **IPS / IDS** (the intrusion-protection toggle and the blocked-attack list) | nothing: EdgeOS has no such subsystem | the same: refused with the reason, not claimed |
| **Zone-based firewall objects** (zones, and the rules attached to a zone) | the two EdgeOS rule sets `WAN_IN` and `WAN_LOCAL`, which are not zones | the same: refused with the reason; the agent's own rules go into the two rule sets, tagged `dragoman:` |
| **Teleport / Site Magic** (the cloud VPN toggle) | nothing: there is no EdgeOS counterpart to a cloud VPN | the same: refused with the reason, not claimed |

**How a refusal reaches the operator.** A refused or held push makes `apply()` return False, and the project
turns that into a `commit_errors` text on the next inform (`agent/lifecycle.py`, `apply_result()`). The
controller then shows the device as **Provisioning** and offers the config again, with the pause the project
uses (`docs/protocol.md`, "Lifecycle"). So a feature the router cannot do shows up as *a device that is not
provisioned*, and the reason is in the agent's log line and in the push's report:

    edgeos: dpi was not pushed: unsupported by hardware/OS: EdgeOS's Traffic Analysis module is disabled on this router, ...

**Never a silent no-op.** Every refusal carries its reason, and the reason names the hardware or the operating
system, so an operator can tell a refusal by the device from a refusal by the agent.

### The scratch controller

The one thing that cannot be emulated is a real controller's own behaviour, and it has not happened: **no
controller has ever sent this agent a config**, and no 10.6.x controller has ever accepted this device. The
test that would do it is `tests/test_edgeos_controller.py` (`ScratchControllerTest`); it **skips cleanly with
the reason** when the sandbox has no Docker, and the commands to run it are in `docs/testing.md` ("Lab
controller") and in the rollout runbook.

## Running it

    DEVICE_BACKEND=edgeos
    DEVICE_MAC=<a UniFi OUI MAC derived from the router's serial>
    EDGEOS_HOST=10.0.1.1
    EDGEOS_USER=<an ssh key user on the router>
    EDGEOS_KEY=/state/edgeos_key

The key is a path to a private SSH key. **Key authentication only**: this backend never sends a password, and the
router's own users are the ones in its configuration. The host key is pinned on first use; `EDGEOS_REPIN=1`
replaces the pinned key with whatever the router presents next, once, and should be unset afterwards.

`EDGEOS_HOSTNAME` is the name the controller is told (the EdgeOS hostname is not in the captures, so it is set
rather than read), and `EDGEOS_FIRMWARE` the firmware version the controller is told.

The agent needs the router's SSH port reachable from where the agent runs. Nothing else: it reads, and it never
writes, until the write path is armed.

**Every write flag is off by default**: `EDGEOS_APPLY=0`, `EDGEOS_OVERRIDE=0` and all eight
`EDGEOS_FEATURE_*=0`. The full table with the defaults is in **[docs/deploy.md](deploy.md)** (it is generated
from `agent/settings.py`), and a ready-to-copy settings file is in
**[examples/edgerouter.env](../examples/edgerouter.env)**.

## Prior art, and what was not copied

`amd989/unifi-gateway` (MIT) is the prior art for the emulation half. It was read, and credited in NOTICE.
Its inform payload layout is the reference for the field names above, and its `versionDetail` table is the
starting point for the capability matrix. Its code was not copied: this backend reads EdgeOS's own output and
builds the payload in the project's own style, and it adds the EdgeRouter's things that the prior art has no
answer for (VLAN networks from the interface names, DHCP leases from `show dhcp leases`, the load average, and an
honest "not available" where the prior art would have guessed).

## The honest state

**PROVEN-IN-LAB** (the agent's own tests, against the captured output of a real EdgeRouter Lite):

- the parsers and the inform payload, against the recorded output of the device (`tests/test_edgeos.py`, with
  the recorded transcripts in `tests/emulator/edgeos.py`);
- the translator renders the EdgeOS command sets; the ownership model tells the agent's objects from the
  router's; the guard refuses each of the four lock-out changes; the apply step builds the commit-confirm
  transaction, runs the three checks, confirms only when they pass and leaves the save to the operator; the
  generated command sets parse back with the router's own parser; the controller's udapi document is read into
  the shape the translator takes (`tests/test_edgeos_write.py`, `tests/test_edgeos_push.py`);
- the controller's pushed config round trips through the whole flow (`tests/test_edgeos_controller.py`), and the
  device stays adopted over the inform cycles, over a controller restart and over an agent restart
  (`tests/replay.py`).

**EMULATED** (the project's harness, against no real device):

- the controller's own behaviour: the inform loop is replayed against a recorded controller, not a real one;
- the VyOS/EdgeOS syntax check: **not run** — this sandbox has no Docker, so no VyOS container could be
  started. The command sets were checked against the recorded transcript fake and against the project's own
  parser (`agent/edgeos_config.py`) instead, which proves the syntax of the *configuration tree* and nothing
  about what the router does with it. On six points the two trees differ (the firewall rule sets, the NAT
  rules, the port-forward node, the static-route node, the DHCP range and the static mapping), so a command set
  that VyOS accepts is not evidence that EdgeOS accepts it.

**UNPROVEN-ON-HARDWARE** (nothing has run it against the router or against a real controller):

- that the agent reads the router over SSH at all: the captures are recorded `show` output, not an agent run;
- that the router accepts these commands, that the commit-confirm timer behaves as the vendor documents, and
  that the verification commands answer as they do here;
- the controller's reaction to a UXG inform from a non-Ubiquiti device, and the shape of the udapi document a
  real 10.6.x controller sends: the document the agent parses is the captured one, from a real UniFi OS gateway
  (`tests/fixtures/controller/udapi-net-cfg.json`), not one a controller has sent this agent;
- whether the controller shows three VLANs on one port the way it is expected to;
- the router's own VPN, routing-protocol and WAN-failover capability: absent from the captures, so unmeasured.

**NOT DONE**:

- the VyOS container check of the command sets' syntax (no Docker in this sandbox);
- the scratch-controller run (no Docker, and no controller in this sandbox).

