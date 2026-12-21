# Security

Report a vulnerability privately through "Report a vulnerability" on this repository's Security tab, not in a
public issue. Expect an answer within a week; this is a spare-time project.

## What counts

The agent sits between a controller and a switch and holds credentials for both, so the reports that matter
most are about:

- adoption: anyone other than your controller getting the agent to accept them (`docs/protocol.md`, "Adoption");
- anything the controller sends making the agent run commands on the switch beyond what the setting means, such
  as a crafted port name or VLAN name reaching the IOS CLI;
- secrets (the switch login, the controller API key, the inform key) reaching a log, the state directory or
  the inform;
- the pinned switch identity (`agent/pin.py`) being bypassed.

Problems in the UniFi controller or in a switch's own firmware should go to their makers.
