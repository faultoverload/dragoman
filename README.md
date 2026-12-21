# unifi-switch-bridge

Run a non-Ubiquiti switch from a UniFi Network controller, as if it were a UniFi switch.

An agent speaks UniFi's device protocol to the controller (inform, adoption, configuration) and drives the real
switch behind it: it reports the switch's ports, counters, MAC table and LLDP neighbours, and turns the
controller's configuration into the switch's own commands. The controller adopts it, shows it in its device list
and topology, and pushes VLAN, port and spanning-tree changes to it like to any of its own switches.

Status: working against a UniFi Network 10.6 lab controller and a UDM Pro on Network 11.2, with two Cisco
Catalyst 3850s behind it (a 3850-24T posing as a USW Pro 24, a 3850-12XS as a USW Pro Aggregation), including
production traffic through the 24T. An OpenWrt backend for Realtek RTL930x switches is the next target.

This is private work. The agent impersonates Ubiquiti devices to Ubiquiti's software, which their terms may not
allow; keep it off anything public.

## How it works

1. **Inform.** The agent POSTs an encrypted status report to the controller's `:8080/inform` every few seconds, in
   the same packet format and with the same fields a real switch sends (`docs/protocol.md`).
2. **Adoption.** An unadopted device reports with the well-known default key. When an admin presses Adopt, the
   controller logs in to the device over SSH with the factory login and runs `syswrapper.sh set-adopt <url>
   <key>`; the agent runs a small SSH server that accepts exactly that. A controller that sees the device behind
   another address skips SSH and sends the key in its answer to the next inform; the agent takes that too
   (`docs/protocol.md`, "Adoption"). Once adopted it takes the site's device credentials instead, and gives that
   login the switch's own CLI as its console.
3. **Configuration.** The controller answers informs with `setparam` messages carrying `system_cfg`, about 400
   lines of `key=value` settings. A backend translates what it understands and applies the difference to the
   switch (`docs/cisco.md` for the Catalyst backend).
4. **State.** The backend reads the switch on every inform: link, speed, counters, MAC table, LLDP neighbours,
   uptime, CPU, memory, temperature, fans and SFP modules. The controller shows them as the device's own.

## Layout

| Path | What |
|---|---|
| `agent/` | The agent and its Dockerfile: `inform.py` (packet format), `sshd.py` and `devauth.py` (adoption, device SSH), `fakeswitch.py` (main loop, simulated backend), `backend.py` (what a backend implements: the abstract class both backends subclass, controller command dispatch, PoE hooks; `docs/protocol.md`, "Backends"), `capabilities.py` (the capability bits claimed for what a backend honours), `lifecycle.py` (cfgversion after apply, authkey gate, missed Forget, URL checks), `mactimes.py` (MAC learn times), `rates.py` (port byte rates), `oneoff.py` (locate, restart, upgrade), `seed.py` and `controller_api.py` (first push after adoption, seeding the controller: `docs/seed.md`), `cisco.py` (Catalyst backend) with its feature modules `cisco_*.py` (`docs/cisco.md`), `pin.py` (the switch's certificate and host key, pinned on first use), `redact.py` |
| `cisco/` | Bootstrapping a Catalyst over its console: `base-config.txt`, `console.py`, `setup-switch.sh` |
| `tools/` | `decode-pcap.py` (decode captured inform traffic, secrets removed), `lab-tests.py` and `lab-shots.js` (tests against a lab controller), `sanitize-replies.py` (scrub recorded controller replies into fixtures) |
| `tests/` | unit tests, the replay harness `replay.py` with recorded controller sequences in `fixtures/replay/` (`docs/testing.md`) |
| `docs/` | `protocol.md`, `cisco.md`, `seed.md`, `testing.md` |
| `NOTICE` | material taken from other projects, with their licences |

## Running the agent

Build `agent/` as an image and run one container per switch next to (or with a route to) the controller. All
settings are environment variables:

| Variable | Meaning |
|---|---|
| `INFORM_URL` | `http://<controller>:8080/inform` |
| `STATE_DIR` | where the agent keeps its key, the controller's config texts, its message log and the switch's pinned identity (mount a volume) |
| `FAKE_MAC` | the device's identity. Use a Ubiquiti OUI: recent Protect releases refuse other prefixes and Network may follow. Derive the low three bytes from something stable, e.g. a hash of the switch's serial |
| `FAKE_MODEL`, `FAKE_MODEL_DISPLAY`, `FAKE_SYSID`, `FAKE_VERSION` | which UniFi model it poses as (`docs/testing.md` has tested choices) |
| `FAKE_HOSTNAME` | initial name |
| `FAKE_IP` | the address to report, when the controller cannot reach the container's own (publish the SSH port 22 there for adoption) |
| `FAKE_BACKEND` | `sim` (made-up traffic) or `cisco` |
| `CISCO_HOST`, `CISCO_USER`, `CISCO_PW` | the Catalyst's management address and login (keep the password in a secrets file) |
| `CISCO_REPIN` | `1` replaces the pinned TLS certificate and SSH host key with what the switch presents next, once per agent start (after replacing or resetting a switch); unset it afterwards (`docs/cisco.md`, "Identity pinning") |
| `CISCO_PORTS` | port map, UniFi port 1 first, e.g. `Gi1/0/1-24,Te1/1/3-4` |
| `CISCO_UPLINK` | UniFi port number of the uplink (default: the up port with the most learned MACs). DHCP snooping needs it and trusts only this port (or, for an aggregated uplink, its port-channel and members); unset or outside `CISCO_PORTS`, snooping is kept off. Never power-cycled |
| `CISCO_APPLY` | `1` applies translated config, `0` only logs the commands it would send |
| `CISCO_SAVE` | `1` runs `write memory` after every push that IOS took without an error (default `0`: running config only) |
| `CISCO_STALE_MAX` | seconds of failed RESTCONF reads (default `600`) after which the last port table's byte rates stop repeating and read as idle, with a warning in the log; port states and clients stay as last read (`docs/cisco.md`, "Identity pinning") |
| `CISCO_VERIFY_MIN` | minutes between drift checks of the running config (default `10`, `0` turns them off) |
| `CISCO_QOS_SOFTMAX` | `100`-`1200` sets `qos queue-softmax-multiplier`, `default` removes it, unset leaves it alone; 1200 stops a 3850's microburst drops behind a 10G uplink (`docs/cisco.md`) |
| `CISCO_STP_MODE` | `rapid-pvst` (default) or `mst`: MST runs one tree with UniFi's RSTP switches (`docs/cisco.md`) |
| `CISCO_ALLOW_RELOAD` | `1` lets the controller's Restart reload the switch (default: logged only) |
| `CISCO_POWERCYCLE_BOUNCE`, `CISCO_POWERCYCLE_PAUSE` | `1` turns a PoE power-cycle into a link bounce on switches without PoE, down for the pause in seconds (default 5) |
| `FAKE_CONSOLE` | `1` turns on the SSH console (the Catalyst's CLI for a login with the site's device credentials); default `0`. The controller's debug console does not use it (`docs/protocol.md`, "Device SSH") |
| `FAKE_FORGET_ON_REJECT` | `1` (default): a run of empty-body HTTP 400s on the adopted key (a Forget whose setdefault never arrived) puts the agent back on the default key, pending; `0` only logs a warning (`docs/protocol.md`, "Lifecycle") |
| `FAKE_CLIENTS` | simulated backend only: this many made-up clients on its connected ports (default 0) |
| `FAKE_FEATURES` | simulated backend only: what it claims to the controller, a comma list of `capabilities.FEATURES` names (default: what the Catalyst backend honours) |
| `FAKE_POE_PORTS`, `FAKE_POE_CAPS`, `FAKE_POE_BUDGET`, `FAKE_POE_CYCLE` | simulated backend only: PoE on the first N copper ports (default all, `0` for none), their `poe_caps` bits (default 35: 802.3af, at and bt type 3; add 4 for passive 24 V, 8 for passthrough), the budget in watts (default 400) and the seconds a power cycle cuts power (default 5) (`docs/protocol.md`, "PoE") |
| `FAKE_SSH_PORT` | the port of the agent's SSH server (default 22, where a controller's SSH adoption connects) |
| `FIRST_PUSH` | `hold` (default): the controller's first config after an adoption is applied only once it matches the switch; `apply`: as it comes (`docs/seed.md`) |
| `CONTROLLER_URL`, `CONTROLLER_API_KEY` or `CONTROLLER_USER` + `CONTROLLER_PASS`, `CONTROLLER_SITE`, `CONTROLLER_CA`, `CONTROLLER_PIN`, `CONTROLLER_INSECURE` | optional REST access to the controller, to write the switch's own port settings into its device record after an adoption (`docs/seed.md`); keep the key or password in a secrets file |
| `FAKE_ACCEPT_UPGRADE`, `FAKE_UPGRADE_SILENCE` | `1` makes a firmware upgrade look done: silent for the given seconds (default 90), then the new version (`docs/protocol.md`) |

The container needs `net.ipv4.ip_unprivileged_port_start=0` (its SSH server listens on 22 as a normal user).

Changing `FAKE_MAC` makes a new device: the controller must adopt it again and starts it from default port
settings. The agent holds that first config until it matches the switch, and with `CONTROLLER_URL` set it writes
the switch's port settings into the controller so that it does (`docs/seed.md`); without it, set the ports in the
controller by hand and the hold ends by itself. While applying, the agent refuses an adoption with the factory
login (it is public) or over inform unless the first push is held and the adoption keeps it on the controller in
`INFORM_URL`.
