# Real transcripts from a WS-C3750G-24T-S

Every file in this directory is a **recording** of what a real switch printed, captured on 2026-12-24 over SSH
with read-only `show` commands. The device is a Cisco Catalyst WS-C3750G-24T-S (24 x GbE, no PoE) running
IOS 12.2(55)SE4 IPBASEK9, hostname `SW3750`.

The first line of each file is the command that was run, so a file says what it is. The captures came from
`/path/to/dragoman-captures/2026-12-24/redacted/cisco3750g/`, which is read-only and
outside this repository.

## What was changed before the files were committed here

The captures were redacted by the code that took them (passwords, secrets, SNMP communities, SSH keys, the
UNMS connection string, serial numbers and public IPv4 addresses are `<REDACTED>`, `<SERIAL>` or `<PUBLIC-IP>`).

On top of that, `tools/mask-captures.py` masked the **client MAC addresses**: the first four hex digits are
kept and the last eight are replaced by a deterministic SHA-256 hash of the original, so the same client keeps
the same masked address on every run and no real device address is published. The switch's own addresses
(`0015.fae3.66xx`, the base MAC `00:15:FA:6E:D4:4D` and the bridge address `0015.fa6e.d44d`) are **kept**: they
are the device, not a client, and the parsers have to recognise them.

To rebuild the fixtures from a fresh capture:

```bash
python3 tools/mask-captures.py <capture-dir> tests/fixtures/cisco12
```

## Measured facts these files record

* `show environment all` is **invalid input** on this image (`show-environment-all.txt`): the IPBASEK9 image
  has no environmental sensor command, so there is no temperature and no fan state to read.
* `show lldp neighbors detail` answers `% LLDP is not enabled` (`show-lldp-neighbors-detail.txt`): LLDP is off,
  so the neighbours come from CDP only.
* `show interfaces trunk` reports both trunks as carrying `1-4094` allowed, with VLANs `1,10,20,30,40` active.
* `show etherchannel summary` reports **0** channels: this switch has no LAG.
* `show ip access-lists` prints nothing: there is no IPv4 ACL on the switch.
* `show monitor` says there is no SPAN session.
* `show port-security` reports no secure port, and `show storm-control` no filter: both features are off.
* `show snmp` says the agent is enabled but SNMP is not usable as a read path here (the read path is the CLI).
