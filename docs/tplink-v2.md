# TL-SG1024DE v2, build 20151221

This opt-in variant of the [Easy Smart backend](tplink.md) reads the old split statistics
tables. It rejects other hardware and firmware signatures. The standard driver stays the default.
Use a separate, persistent, private state directory for each switch. The web interface uses
plain HTTP and a single login. Isolate management traffic and avoid concurrent web sessions.
Use a Linux agent with a reliable path to the switch. Start in read-only mode.

## Start with monitoring

Set `DEVICE_BACKEND=tplink`, `TPLINK_DRIVER=sg1024de-v2`, `TPLINK_HOST` and
`TPLINK_UPLINK` (the measured switch's physical port number, 1 through 24).
Choose a controller model with enough ports as in [deployment](deploy.md).
Set `TPLINK_READ_ONLY=1` and leave `TPLINK_APPLY=0`. Use the usual login variables or
point `TPLINK_LOGIN_FILE` at a private, read-only file containing the username and password on
separate lines. Use only one login method. Never add that file to a build context.

The agent polls every 30 seconds. UniFi gets link, speed, duplex, packet and error counters.
There is no per-port client discovery. Local sample files are off by default.
Set `TPLINK_LOCAL_SAMPLES=1` for `latest.json` and `history.jsonl`, including packet rates
and error deltas. History rotates once at about 4 MB. Treat the entire
`STATE_DIR/sg1024de-v2` directory as sensitive, including backups and history.

## Optional traffic counters

The switch reports packets without lengths. To get real uplink octets, configure a directly
connected peer with read-only SNMPv3 access to IF-MIB. The peer must support authPriv,
64-bit octet counters, ifName, ifAlias, operational state, speed, errors and discards.
Install Net-SNMP's `snmpget` in the agent environment. For example, extend an existing local
agent image with this separate Dockerfile, using an empty build context apart from the Dockerfile.

```dockerfile
FROM dragoman:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends snmp && rm -rf /var/lib/apt/lists/*
USER 1000:1000
```

Mount a private directory containing Net-SNMP's `snmp.conf` read-only, readable by the agent.
Set `SNMPCONFPATH` to that directory. Configure the SNMPv3 user, protocols and passphrases there.
Set `TPLINK_PEER` to the peer's DNS name or IPv4 address, `TPLINK_PEER_INDEX` to its ifIndex
and `TPLINK_PEER_NAME` to its exact ifName. Optionally require `TPLINK_PEER_ALIAS`.
Check identity and speed before trusting counters. Peer transmit is switch receive and vice versa.
Peer errors and discards are kept separately in local samples.

To estimate access-port octets, also set `TPLINK_TRAFFIC_ESTIMATE=1`.
The rolling window defaults to 300 seconds
(`TPLINK_TRAFFIC_WINDOW`, 60 to 1800). Each direction uses the corresponding ratio of
uplink byte and packet deltas. For example, access RX uses uplink TX. The agent bounds
increments by link speed, persists totals, and skips gaps, resets and speed transitions.
A failed peer read repeats the last measured uplink totals in memory while the link
is up. It suspends estimation until two fresh samples arrive. Estimation stores totals in
`estimates.json` independently of local sampling. A damaged state file resets estimates
to zero with a warning. The uplink never gets estimated counters.

UniFi displays estimates in the same fields as measured bytes. Traffic between access ports,
multicast replication and differences in packet size can skew both totals and rates.
Leave estimation off for accounting or where estimated values could be misleading.

## Rates and hardware coverage

The driver polls the byte counters every 30 seconds. Informs can arrive more often.
Controllers that compute their own rates between informs may show zero on a repeated sample
and a spike on the next fresh sample. Compare totals over several polls. When enabled,
`latest.json` reports peer Mbps over the actual sampling interval when available.

The split tables were checked on a TL-SG1024DE v2 running 1.0.1 Build 20151221.
UniFi Network showed all 24 ports with the original implementation. The controller version
is omitted for privacy. The synthetic tests use a non-final uplink and simulated peer counters.
Two live samples also confirmed real peer octets and access estimates with this driver.

## Optional configuration through UniFi

Use `TPLINK_READ_ONLY=0` with `TPLINK_APPLY=0` to compare settings without writing.
The standard PolledBackend first-push hold, optional controller seeding, dry-run log,
protection checks and drift repair apply here. See [first push](seed.md). If a read of
configuration fails the port statistics still work. Review each difference, including
speed settings and any tagged networks from an Allow All profile, before enabling writes.
A profile can request a fixed speed even when the link currently negotiates that speed.

Only set `TPLINK_APPLY=1` after keeping an independent backup and arranging local recovery.
Use a separate state directory per device. Keep other administrators out during changes.
An accepted batch can affect multiple ports, including previously idle ones.
`TPLINK_UPLINK` and `TPLINK_PROTECT` ports are protected against edits and mirror selection.

* Requires 802.1Q without aggregation and a complete set of port modes. Keep VLAN 1 untagged
  everywhere. Its extra untagged membership is preserved, even on a port with a different
  PVID. UniFi cannot represent both. Verify isolation separately. Other VLANs can be
  tagged on multiple ports. Untagged members must agree with the PVIDs.
* Pre-create VLANs in the switch UI. An unknown tagged VLAN is omitted with a note.
  An unavailable native VLAN keeps the live membership of that port. The driver neither
  deletes VLANs nor removes their last member. Use simple names up to 16 letters, digits,
  underscores or hyphens. Check the dry run again after adding a VLAN.
* The controller can change port state, speed, duplex, egress limits and one bidirectional
  mirror. Use an enabled, disconnected destination and an enabled source.
  Ingress limits and switch-wide loop prevention remain under the physical UI's control.
* Before a write the driver checks the live switch, saves a local binary backup and verifies
  its length and local read-back. This does not prove restorability. It widens memberships
  before narrowing them and sets PVIDs last. It checks all managed fields and uplink status
  before saving **the whole running configuration** to flash, then reads them again.
* Rollback is best effort. A power loss or loss of management connectivity can interrupt it.
  An interrupted or unverified transaction leaves `pending.json` in the driver's private state
  directory and blocks further writes. Stop the agent, verify the physical switch, restore
  the saved configuration through the web UI if needed and align the controller before
  archiving the marker. Keep backups private and manage their retention locally.

On an unused TL-SG1024DE v2 port, the shared writer applied a native VLAN change,
tagged membership, forced 10 Mb/s half duplex and an egress limit, then disabled the port
and restored the original settings. An isolated agent used synthetic controller messages.
Each step was saved and read back. All 24 ports matched the original managed configuration
in two subsequent sessions. Binary exports were stable after restoration but differed from
the pre-test backup in 20 bytes of unknown meaning. No full backup was imported.
Multi-port writes, mirroring and failure recovery were simulated. Rate enforcement and
end-to-end provisioning from a live controller remain unverified.
