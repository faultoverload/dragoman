# MikroTik SwOS Lite backend

> **A starting point.** It runs on one CSS610-8G-2S+ with SwOS Lite 2.21, adopted by a UDM Pro SE on Network 11.1, where
> everything it sets and the undo are proven on an unused port ("Proven, and not"). Start in dry run.

`DEVICE_BACKEND=swos` puts a MikroTik on SwOS Lite behind the controller, over the API its own web page uses. Full SwOS
(CSS3xx, CRS3xx) names its settings differently: the agent says so and changes nothing. For RouterOS see `docs/routeros.md`.

## Running it

    DEVICE_BACKEND=swos
    DEVICE_MODEL=USLP8P
    DEVICE_MODEL_DISPLAY=USW-Pro-8-PoE
    DEVICE_SYSID=60762
    SWOS_HOST=192.0.2.10
    SWOS_USER=admin
    SWOS_UPLINK=1
    SWOS_APPLY=0

`SWOS_PW` goes in the secrets file. SwOS has HTTP only: digest authentication keeps the password itself off the network,
but the settings are readable on it, so keep the switch on a management network. Save a backup on the switch's System
page before setting `SWOS_APPLY=1`.

## What it sets

| UniFi | SwOS |
|---|---|
| native VLAN | the port's Default VLAN ID, and its membership in that VLAN; none: VLAN Receive "only tagged" |
| tagged VLANs | membership in the VLANs table; VLAN Receive "any" with some, "only untagged" with none |
| VLANs at all | VLAN Mode "strict" on every port, Force VLAN ID off |
| port name | Name on the Link page, at most 15 characters |
| port disabled | Enabled on the Link page |
| spanning tree on a port | RSTP per port |

Every port is the controller's. Port isolation, mirroring, rate limits, speeds, ACLs and IGMP snooping stay as they are on
the switch. Not translated: link aggregation (the agent sends nothing while a port is in one), bridge priority, BPDU
guard, forced speeds, Restart, Reset Stats.

It reports link, speed, duplex, traffic, errors, spanning tree, uptime, CPU temperature and the MAC table. SwOS Lite does
not say which VLAN a MAC address is in, so each is shown in its port's untagged VLAN. It has no LLDP either.

## Applying

SwOS has no transaction and does not undo a change by itself. Instead:

- the uplink (`SWOS_UPLINK`) is never disabled, and its untagged VLAN and spanning tree are never changed: a config that asks
  for it is refused whole, with the reason in the log. The agent must reach the switch through that untagged VLAN;
- ports are added to VLANs first, then moved, then taken out of the old VLANs;
- the settings are read back, and when they differ after 30 seconds the old ones are written back.

If the agent stops in the middle of this, the switch keeps what was written so far.

## Proven, and not

On a CSS610-8G-2S+ with SwOS Lite 2.21, from the controller and on a port with nothing plugged in: another VLAN, a port name,
spanning tree off and on, the port disabled and enabled, and a trunk without an untagged VLAN. Also the port table, the
config of all ports read right, and the first-push hold and its release. The undo ran there too, with one write that
failed and with one dropped without an error (both forced in the agent): both times the switch's backup file was identical to the one before.

Not proven: traffic through a port after its change; an undo when the agent has really lost the switch; other models.
