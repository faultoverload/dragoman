# Testing against a lab controller

A throwaway UniFi Network controller (the self-hosted `linuxserver/unifi-network-application` image with its
MongoDB) in the same Docker stack as the agents keeps every experiment away from a production controller: informs
and the adoption SSH stay on the stack's own network, and only the controller's web page is published.

## Tools

`tools/lab-tests.py` (environment in its docstring):

| Command | What it does |
|---|---|
| `models` | adopts the simulated switch as each model in `MODELS` and records what the controller makes of it |
| `actions`, `actions2` | sends each switch setting and command through the controller's API and records what reached the switch (its message log and `system_cfg` diffs) |
| `resilience` | stops the simulated switch for 150 s, then restarts the controller, and records the states |
| `adopt <model>` | leaves the simulated switch adopted as that model |

The simulated switch logs every non-noop controller message to `messages.jsonl` (secrets redacted) and keeps
each `system_cfg` under `cfg/` in its state directory.

`tools/lab-shots.js` screenshots the device list, the switch's panel, its port strip and Port Manager.

## Scratch devices

Lifecycle experiments (adoption, Forget, failed pushes; `docs/protocol.md`, "Lifecycle") ran without touching the
lab's own agents: the branch's `agent/` copied into the simulated switch's container under `/tmp`, started there as
a second process with its own `STATE_DIR`, a made-up `FAKE_MAC` (`02:…`) and `FAKE_IP` set to an address nobody
answers on (a documentation address such as `192.0.2.80`). Its SSH server is left off, since port 22 belongs to the
container's agent. Because the reported address is not the one its informs come from, the controller adopts it over
inform, with no SSH step; the scratch device is then forgotten in the controller and the process stopped and
deleted. A small wrapper made `apply()` fail while a flag file existed, to watch a push that does not go through.

## Which model to pose as

Tested on Network 10.6.109 with 24 copper ports reported as 2.5G plus SFP+ cages. Every model adopted and drew
every copper port as 2.5 GbE; the model mostly decides the drawing. All of these label their ports PoE++.

| Model (inform `model`) | Drawing |
|---|---|
| USW Pro Max 24 PoE (`USPM24P`, sysid 60763) | 24 ports in a row, then 2 SFP cages |
| USW Pro XG 24 PoE (`USWPXG24P`, sysid 60740) | the same; the real one has 25G cages |
| USW Pro HD 24 PoE (`USPH24P`, sysid 60786) | its own faceplate with cages stacked two high; with 28 ports reported, two stay empty |

For gigabit Catalysts: USW Pro 24 (`US24PRO2`, sysid 60215) for 24 copper + 2 SFP+, USW Pro Aggregation
(`USAGGPRO`, sysid 60199) for SFP+ switches. Model shortnames, port layouts and system IDs are in the controller's
own device database, `/usr/lib/unifi/dl/uidb/uidb.json`.

## Traps

- On Network 10.6.109, `cmd/system add-default-admin` answers ok and creates nothing, and `set-installed` then
  locks the setup page; an admin can be inserted into MongoDB instead (`admin` with a SHA-512 crypt `x_shadow`,
  plus `privilege` rows on the `super` and `default` sites).
- The linuxserver controller logs its MongoDB URI, password included, in `server.log` at every start, and keeps it
  in `data/system.properties` (escaped colons), which it does not rewrite from the environment.
- asyncssh logs each command in full at INFO, which would print the set-adopt key; the agent sets its logger to
  WARNING.
- Pressing Adopt while the agent restarts fails the SSH step (ADOPT_FAILED); `lab-tests.py` stops the old
  container, waits for the agent's SSH server, then adopts.
- UniFi sends an aggregation as `opmode=aggregate` + `lag=<id>` on each member and a mirror as `opmode=mirror` +
  `mirror_port=<source>` on the destination port (docs/cisco.md, "Aggregation and mirroring").
- Link aggregation needs `aggregate_members` in the port override on 10.6 (`aggregate_num_ports` is refused with
  `InvalidAggregateMember`); jumbo frames are refused per device and set on the site's `global_switch` setting.
- The self-hosted controller now advertises UniFi OS Server, which may be the way to test against Network 11.x
  without a console.
