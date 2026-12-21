# The UniFi device protocol, as observed

Observed in December 2026 between UniFi Network 10.6.109 (self-hosted) / 11.2.51 (UDM Pro) and real USW switches
(USW-Pro-24-PoE on firmware 8.0.8, USW Flex 2.5G 5 on 7.4.12), then reproduced by the agent. The packet layout
matches the reverse-engineered notes in jk-5/unifi-inform-protocol and the unofficial UniFi guide.

## Packets

A device POSTs one packet to `http://<controller>:8080/inform` (`Content-Type: application/x-binary`,
`User-Agent: AirControl Agent v1.0`) and gets one back in the same format (`agent/inform.py`):

    0   4  magic "TNBU"           16 16  IV
    4   4  packet version (0)     32  4  payload version (1)
    8   6  device MAC             36  4  payload length
    14  2  flags                  40  .  payload

Flags: `0x01` encrypted, `0x02` zlib, `0x04` snappy, `0x08` AES-GCM. The key is the device's authkey (16 bytes as
32 hex characters). GCM uses the 40-byte header as associated data, with the tag at the end of the payload;
compression is applied before encryption. Observed: the USW-Pro-24-PoE sends GCM + snappy (`0x0d`), the Flex 2.5G
GCM + zlib (`0x0b`), the controller answers GCM uncompressed (`0x09`). The agent sends GCM + zlib.

`tools/decode-pcap.py` decodes a capture of this traffic taken on the controller (the pcap holds only ciphertext;
the script fetches authkeys from the controller's API into memory and writes every message with secrets redacted).

## Informs

A switch informs about every 28 s; the normal answer is `{"_type": "noop", "interval": 28}`. A 26-port switch's
inform is about 10 KB of JSON: identity (`mac`, `serial`, `model`, `model_display`, `version`, `sysid`),
`port_table` (per port: `up`, `speed`, `media`, `speed_caps`, PoE, STP, counters, its MAC table, `is_uplink`),
`lldp_table`, `if_table`, `sys_stats`, `system-stats`, `switch_caps`, capability bitmasks.

What the controller uses from them, as far as tested:
- The model decides the drawing (faceplate, port rows); port types and speeds come from the report itself.
  A 2.5G copper port is `media: "2P5GE"`, `speed_caps: 1048687`; gigabit `GE`/`1048623`; SFP+ `SFP+`/`1048928`.
- The uplink speed shown in the device list is the speed of the port flagged `is_uplink`.
- Clients are placed on the deepest switch whose port MAC table holds their MAC.
- Topology links come from `lldp_table`: an entry whose `chassis_id` is a known device's MAC places this device
  under that one, on `port_id`.
- Missing three informs (about 45 s) shows the device as disconnected; it is Connected again on the next inform.

## Adoption

1. An unadopted device informs with the default key `ba86f2bbe107c7c57eb5f2690775c712`; the controller answers
   HTTP 404 and lists it as pending (state 2).
2. On Adopt, the controller logs in over SSH with `ubnt` / `ubnt` and runs
   `/usr/bin/syswrapper.sh set-adopt <inform-url> <authkey>`. Its SSH client offers no ed25519 host keys (the
   agent's server has RSA and ECDSA keys) and needs older key exchanges. If this step fails the device is marked
   ADOPT_FAILED and its default-key informs are rejected until the device is deleted in the controller, which then
   answers the next inform with `setdefault`.
3. The next inform, under the new key, gets `setparam` with `mgmt_cfg` (authkey, cfgversion, inform URL) and
   `system_cfg`. The device reports the cfgversion it has applied; from then on it is Connected (state 1).

A device whose reported address differs from the one its informs come from is adopted without SSH (Network
10.6.109 logs `discovered via L3 inform, skip SSH adoption`): the reply to its next default-key inform carries
`mgmt_cfg` with the authkey. The inform URL's host must then be an IP literal; with a host name the controller logs
`invalid inform_ip <name>` and answers HTTP 400 (`docs/seed.md`).

The controller accepted locally administered MACs (`02:…`) in these tests; Protect has started refusing
non-Ubiquiti MACs, so use a Ubiquiti OUI.

## What arrives for each change

Settings arrive as a whole new `system_cfg` in `setparam`. Lines that changed, per action in the controller:

| Change | Lines in `system_cfg` |
|---|---|
| Rename the device | `resolv.host.1.name=<name>`; the controller drops spaces, dots, underscores and non-ASCII from the name first |
| A new VLAN network on the site | `switch.vlan.N.id=30`, `.mode=tagged`, `.status=enabled` |
| Port native VLAN 30, nothing tagged | `switch.port.4.pvid=30`, `switch.vlan.1.port.4.mode=exclude`, `switch.vlan.2.port.4.mode=untagged` |
| PoE off | `switch.port.5.poe=shutdown` (was `auto`) |
| Forced 2.5G full duplex | `switch.port.7.speed=2500`, `.autoneg=disabled`, `.duplex=enabled`, `.ld_mode=disabled` |
| Port name | `switch.port.8.name=Office AP` |
| Link aggregation, ports 9-10 | `switch.port.{9,10}.opmode=aggregate`, `.lag=1` |
| Mirror port 12 to 11 | `switch.port.11.opmode=mirror`, `.mirror_port=12` |
| Broadcast storm control, isolation | `switch.port.13.stormctrl.status=enabled`, `.type=rate`, `.bcast=100`, `.isolation=enabled` |
| Storm control, multicast and unknown unicast, percent | `switch.port.14.stormctrl.status=enabled`, `.type=level` (or `rate`, packets per second), `.mcast=50`, `.ucast=20`; a key exists only for each kind that is set |
| Port security, two MACs | `switch.port.16.port-security=enabled`, `.port-security.mac.1=aa:bb:cc:00:00:01`, `.mac.2=...` |
| STP priority | `switch.stp.priority=4096` |
| Port STP edge on / off / auto | `switch.port.2.stp.edge=enabled` / `disabled` / `auto` (override `stp_edge_state`) |
| Port BPDU guard | `switch.port.6.stp.bpdu_guard=enabled` (override `stp_bpdu_guard_enabled: true`) |
| Port STP off | `switch.port.1.stp.port_mode=disabled`, and its `stp.edge` and `stp.bpdu_guard` lines disappear (override `stp_port_mode: false`) |
| Jumbo frames (site setting) | `switch.jumboframes=enabled` |

VLAN membership: each `switch.vlan.N` has a default `mode` for every port (VLAN 1 `untagged`, other networks
`tagged`, i.e. "allow all"); `switch.vlan.N.port.P.mode` overrides it per port (`untagged`, `tagged`, `exclude`)
and `switch.port.P.pvid` sets the native VLAN.

One-off actions arrive as their own messages: PoE power-cycle `{"_type":"cmd","cmd":"power-cycle","port":6}`
(only for a port that reports PoE; otherwise the API refuses it with `api.err.InvalidTargetPort`),
locate `{"_type":"cmd","cmd":"set-locate"}` / `unset-locate`, restart `{"_type":"reboot","reboot_type":"soft"}`,
firmware upgrade `{"_type":"upgrade","version":"7.6.11.17272","md5sum":…,"url":…}`. Force-provision sends nothing
when the config is unchanged.

Spanning tree on 10.6.109: a device-level `stp_version` change is refused (`api.err.SpanningTreeChangeNotAllowed`),
and the override fields `stp_root_guard` and `stp_loopback_detection` (present in the web app) are dropped on save
for a USW Pro Aggregation, so nothing reaches the device. In the port table the web app knows three `stp_state`
values, `forwarding`, `discarding` (drawn as Blocked) and `disabled`.

## Disabling a port

On Network 10.6 a port override with `forward: disabled` is stored as `forward: all`, and a port profile with
`forward: disabled` as well; neither reaches the device. The web UI's "Port: Disabled" radio does something else
(read from its bundle): it sends the override

    {"port_idx": 19, "native_networkconf_id": "", "tagged_vlan_mgmt": "block_all", "port_security_enabled": true}

i.e. no native network, no tagged networks, and port security on. `ethernet_overrides` (`disabled: true` per
`ifname`) is the same switch for gateway/AP interfaces and is refused for a switch port
(`InvalidEthernetOverride`). What the device receives, tried one field at a time:

| Override | `system_cfg` |
|---|---|
| native `""` + `block_all` | `switch.port.19.status=disabled` |
| `port_security_enabled: true`, no MAC list | `switch.port.19.status=disabled` and `switch.port.19.port-security=enabled` |
| `port_security_enabled: true` with `port_security_mac_address` | `port-security=enabled` and `port-security.mac.1=...`; no `status` line: a MAC filter, not a disabled port |
| `forward: disabled` alone | nothing |

An enabled port has no `status` line at all. The reliable signal for "switched off" is therefore
`switch.port.N.status=disabled`.

## Site settings

Keys the site-wide settings produce, tried through the controller's API one at a time (lab, Network 10.6.109,
the setting is `global_switch` unless a network is named):

| Setting | Field | `system_cfg` |
|---|---|---|
| Jumbo frames | `global_switch.jumboframe_enabled` | `switch.jumboframes=enabled` (`switch.mtu=9216` is constant) |
| DHCP snooping | `global_switch.dhcp_snoop` | `switch.dhcp_snoop.status=enabled` (the default; it was on in the production capture too) |
| DHCP guarding | network `dhcpguard_enabled` + `dhcpd_ip_1..3` | `switch.dhcp_guard.N.server=<ip>`, `.vlan=<VLAN id>`, `.status=enabled`; the network's own gateway address is added as one more server |
| IGMP snooping | network `igmp_snooping` | see below |
| 802.1X | `global_switch.dot1x_portctrl_enabled` (needs `radiusprofile_id`, else `MissingRadiusProfileId`); `dot1x_fallback_networkconf_id`; per port `dot1x_ctrl`, `dot1x_idle_timeout` | `switch.dot1x.status=enabled`, `switch.dot1x.dynvlan=disabled`, `switch.radius.auth.1.ip/.port/.secret`, `switch.dot1x.guest_vlan=<VLAN id>`, and on every port `switch.port.N.dot1x.mode=force_authorized` (or `auto`, `mac_based` with `.idle_timeout=<s>`, `force_unauthorized`). With the site switch off the port settings send nothing |

IGMP snooping: setting `igmp_snooping` on a network changed nothing in the lab controller's `system_cfg` (it
sends no `switch.multicast.*` or `switch.vlan.N.igmp_*` lines to the simulated switch at all, with or without a
gateway on the network). The keys come from a `system_cfg` captured from a UDM Pro on Network 11.2.51
(`tests/fixtures/system_cfg_us24pro2_udm.txt`), which carries them for the default network only:

    switch.vlan.1.igmp_snooping=true        switch.vlan.1.igmp_querier_status=false
    switch.vlan.1.igmp_fastleave=false      switch.vlan.1.igmp_querier=<address>
    switch.vlan.1.forward_unknown_multicast=false
    switch.multicast.forward_unk_mcast_router_ports=true    switch.multicast.flood_known_protocols=true

(`igmp_maxresponse`, `igmp_mcrtrexpiretime`, `igmp_groupmembership` and `igmp_supression` are there too.) `N` is
the controller's VLAN index, as in `switch.vlan.N.id`.

## Port table: SFP fields

A cage reports `sfp_found`. A port with a module adds `sfp_vendor`, `sfp_part`, `sfp_serial`, `sfp_rev` and
`sfp_compliance` (a string such as `10GBASE-CX1`), and, when the module has diagnostics, `sfp_temperature`,
`sfp_txpower`, `sfp_rxpower` and `sfp_current`. These are the names UniFi's own API shows for a switch port; the
inform captures decoded so far (no module with diagnostics among them) only show `sfp_found`, so the other names
are from the API and unconfirmed in an inform. Top level: `has_temperature`, `general_temperature` (whole degrees C),
`overheating`, `has_fan`, `fan_level`; a switch without a fan or sensor omits them.

## One-off messages

What the agent does with them (`agent/oneoff.py`; the backend does the hardware part, `docs/cisco.md`):

- Locate: the inform reports `locating: true` from `set-locate` until `unset-locate` or a restart.
- Restart: the simulated backend resets its uptime; the Catalyst backend reloads only when allowed.
- Upgrade: ignored by default, so the controller keeps offering the update. With `FAKE_ACCEPT_UPGRADE=1` the agent
  acts like a device that installed it: no informs for `FAKE_UPGRADE_SILENCE` seconds (default 90; three missed
  informs show it as disconnected, as during a real upgrade), then an uptime that starts again and the requested
  version. Nothing is downloaded. The version is kept in `state.json` while `FAKE_VERSION` stays the same.
  Not yet watched against a controller: whether it clears the pending update without anything else.

## Device SSH

A real device takes the factory login `ubnt` / `ubnt` until it is adopted. The site's device credentials then
arrive in `system_cfg` and replace it:

    users.status=enabled
    users.1.name=<site user>
    users.1.password=$6$...        (SHA-512 crypt)
    users.1.status=enabled
    users.2.name=nobody
    users.2.password=x
    users.2.shell=/bin/false
    sshd.auth.passwd=enabled

The agent does the same (`agent/devauth.py`): once a `system_cfg` with a `users.` section has arrived, only its
enabled accounts with a real crypt hash and a login shell are accepted (the hash is verified with passlib), and
`sshd.auth.passwd=disabled` refuses passwords. `setdefault` brings the factory login back. A `system_cfg` with no
`users.` lines leaves the factory login in place.

Commands are parsed for `set-adopt` / `set-inform` and answered with exit 0. One exception: the Catalyst backend
refuses an adoption made with the factory login while `CISCO_APPLY=1` (exit 1, logged), since before adoption, or
after a Forget, that login is public and whoever adopts the agent would run the switch; it lets one through only
when the first push is held and the new inform URL reaches the controller in `INFORM_URL` (`docs/seed.md`). An interactive session (a shell request, as from the controller's debug console or an admin's
`ssh`) gets the backend's console, and only after a login with the site's credentials; the factory login gets a
one-line refusal. `FAKE_CONSOLE=0` turns the console off. The simulated backend has no console. Not yet watched: what the controller's debug console sends once connected.
