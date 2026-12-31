# EdgeOS: the staged rollout

**Nothing in this runbook has been run against the real router through the agent.** Every command set the
agent would send has only ever been checked against the captured output of an EdgeRouter Lite (the captures of
2026-12-24) and against the project's own parser. No part of the write path has been run against a router
that was answering. The read path has run against a real router and a real controller (docs/edgeos.md), the write
path has not. Read every step below as "this is the order to do it in", not as "what happens".

The router this is written for is the network's only router and its WAN edge: a mistake takes the whole network
offline, and a lock-out cannot be fixed from outside (the WAN is assumed unreachable). So the runbook is
staged, one feature at a time, with a verify command and a rollback for each stage, and the console within
reach from stage 3 on.

What the write path does and does not do is in **[edgeos.md](edgeos.md)**; this page is the order to do it in.

## The three settings that decide everything

| Setting | What it is | Default |
|---|---|---|
| `EDGEOS_APPLY` | the master switch: without it the agent reads, whatever the feature flags say | `0` |
| `EDGEOS_FEATURE_<NAME>` | one flag per feature the agent could push; there is no "all" switch | `0` |
| `EDGEOS_OVERRIDE` | writes the agent's own value back over a hand-made change to an object the agent owns | `0` |

All of them are off by default, and the table with every flag is in **[deploy.md](deploy.md)**. The flags are
edited in `examples/edgerouter.env` (or the file your compose stack points at), and the agent is restarted
after each change: `docker compose up -d` again, or `docker compose restart dragoman`.

**The rule of the runbook: one flag at a time, and only after the dry run has said what it would do.** The
dry run is the default: with `EDGEOS_APPLY=0` the agent still parses the controller's config and renders the
changes, and puts them in `last_push` as `{"sent": False, "dry_run": True, "changes": [...]}`. Nothing is
sent. Read those changes before the next stage.

**What the agent says, and where.** The agent's log line is the report:

    edgeos: the write path is off (EDGEOS_APPLY=0, features on: none); 3 change(s) were rendered and none was sent to 198.51.100.30
    edgeos: 1 change(s) committed and confirmed on 198.51.100.30; the operator has to save it
    edgeos: the change was committed but not confirmed (...); the router goes back to the configuration it had
    edgeos: the push was held (...); nothing was sent to 198.51.100.30
    edgeos: dpi was not pushed: unsupported by hardware/OS: ...

`docker compose logs -f dragoman` shows them. The same report is in `last_push`, with `dry_run`, `changes`,
`refused`, `checks`, `commands` and `save_command` in it.

## Stage 0: the console, before anything else

**Before stage 1, and before stage 3 in particular: put a serial console on the router.** The EdgeRouter
Lite has no USB console port, so this is a USB-serial adapter into the router's serial header, or a
laptop with an Ethernet cable and the router's own management address typed in by hand. What matters is
that there is a way in that does not go through the network the agent is about to change.

| Way in | What it is | When it is the only way |
|---|---|---|
| **Serial console** (USB-serial adapter on the router's serial header) | the router's own terminal, independent of the network | after a change that broke the management address |
| **A laptop on the LAN, with the management address typed in by hand** | the router's web UI and SSH, if the LAN still carries | after a change that broke the WAN, not the LAN |
| **A laptop on the WAN** | the router from the outside | not a way in: the WAN is assumed unreachable after a lock-out |
| **Physical reset** (the reset button) | the router boots with the default configuration and no LAN addressing | the last resort: it erases the configuration |

**The reset button is a last resort and it erases the configuration.** It is the "Reset to Default" button
in the router's reset configuration (`reset configuration to default` on the CLI, or the button), and it
**clears the startup/boot configuration (`config.boot`)**: the router comes back as a fresh router, with the
WAN's DHCP lease and without the agent's configuration. That is a working router with no LAN addressing to
speak of, and it is the reason stage 3 asks for the console within reach: after a reset, the agent cannot
log in, because the address it knows is the one that was just erased.

**After a recovery.** The agent's own objects are gone with the configuration, so the controller's view and
the router's no longer agree. The drift check will say so, and the next push will make them agree again.

## Stage 1: the read-only seed

**This stage needs no flag.** The read path runs with every flag off, and it is the stage everything else
stands on.

The seed imports the router's own configuration into the controller's view
(`agent/edgeos_seed.py`): the interfaces and their addresses, the VLANs, the WAN, the DHCP scopes and their
static mappings, the DNS forwarders, the static routes, the NAT rules, the port-forwarding rules and the
firewall rule sets. Every object in it says the **router** owns it, so the agent never writes it back. A
newly adopted device has nothing in the controller but defaults, and the controller's first config says
"everything at its defaults"; applied to a router that already carries the network's traffic, that would strip
its VLANs, its addresses and its rules in one push. The seed is what stops that.

**Do this:**

1. Start the agent with every flag off (the default) and let it adopt in the controller.
2. Wait for one full inform cycle.
3. In the controller, check that the gateway's networks, its DHCP scope, its DNS forwarders and its routes
   match the router's own configuration.

**Verify:**

    docker compose logs dragoman | grep edgeos
    # the controller shows the gateway with the router's own networks and no changes pushed

On the router itself, the agent's own read is what the controller's view was built from, so compare the
two by hand once:

    show configuration | match dhcp-server
    show ip route
    show interfaces detail

**Rollback:** nothing to roll back. The seed only reads, and the agent sends nothing. If the controller's
view is wrong, delete the device from the controller and adopt it again: the seed is read afresh at every
adoption, because a new controller has a view of its own.

**One thing to know before stage 2.** A gateway that keeps its configuration is not written to at every
start, and the seed is what the drift check compares against: the seed is the configuration the
controller's view was built from, and the drift check reads the router's configuration again and compares
it. So the seed is also the **baseline for the drift check of every stage below**.

## Stage 1b: prove the revert on the router, before any flag is set

**What is known (read off the router's own scripts on 2026-12-29):** the router's revert is a **reboot into the
saved configuration** (`docs/edgeos.md`, "The revert flow"): `vyatta-config-mgmt.pl --action commit-confirm` copies
`/config/config.boot` aside and schedules an `at` job that writes it back and reboots; `--action confirm` removes
the job. The wrapper the agent first used has no `commit-confirm` at all, so the agent now arms the router's own
script before it commits. The arming is proven on the real router (2026-12-30: as root, under a terminal, with
`echo y |` for the "Proceed?" question; step 2). What step 3 checks is that the job really fires and the router
really comes back on its saved configuration.

With the serial console attached and the family told:

1. **Save the running configuration**, on the console: `configure`, `save`, `exit`. The agent refuses to push while
   the saved and the running configuration differ, because the revert would throw the difference away. (It compares
   the saved file with `cli-shell-api showConfig`, not with `show configuration`, which masks the secrets.)
2. **The arming, without a change (nothing is committed; costs nothing if it works):**

       python3 tools/edgeos-revert-test.py arm --host <router> --user <agent user> --key <agent key>

   It runs the agent's own precheck, arms a 2-minute revert through the agent's own session, checks that the job
   file exists, and confirms at once. The last lines must show the job file gone and `atq` empty. If the confirm
   fails the router reboots in 2 minutes into the configuration you just saved.
3. **The revert itself, with one harmless change (the router reboots; WAN down for a boot):**

       python3 tools/edgeos-revert-test.py fire --host <router> --user <agent user> --key <agent key>

   It commits `set system host-name revert-test` with a 2-minute revert and does **not** confirm, then polls every
   10 seconds for 6 minutes. Write down: when the router went down, when it answered again (the WAN outage), and
   the host name it came back with, which must be the old one. Watch the console as well.
4. Check the verification commands in the shell the agent uses: `ssh <router> 'ping -c 3 -W 2 <gateway>'` must print a
   `received` summary, and `ssh <router> 'host -W 5 a.root-servers.net 127.0.0.1'` must say `has address` (or the name you set in `EDGEOS_VERIFY_DNS_NAME`; not `localhost`, which the router answers without its resolver). (`nslookup` is
   not installed on EdgeOS, and the operational wrapper refuses `ping`.)

Write the result into `docs/edgeos.md`, in "Still unproven on hardware". **Do not set `EDGEOS_APPLY=1` before steps 2
and 3 are done.** After a real push, **save by hand** before the next one: the agent confirms but does not save, and
refuses the next push while the two differ.

## Stage 2: the dry run of one feature

Still no flag on the master switch: this is what the write path does with `EDGEOS_APPLY=0`, and it is the
stage where the mistake is caught, because nothing is sent.

**Do this:**

1. Turn **one** feature flag on in the settings file, and leave `EDGEOS_APPLY=0`.
2. Restart the agent.
3. Read the rendered changes in the log and in `last_push["changes"]`.

**Verify:**

    docker compose logs dragoman | grep "the write path is off"
    # "... 3 change(s) were rendered and none was sent to 198.51.100.30"

    python3 tools/edgeos-translator-preview.py
    # the same command sets, printed for the eyes, to check by hand against the router's syntax

**What to look for in the rendered changes:** every change's `kind`, its `path`, and above all its
`commands`. If a command touches the WAN's address, `eth1`'s own address, the SSH service, the `system login`
users, the DHCP scope of the management VLAN, or a `0.0.0.0/0` route, it is refused and it is **not** in
`changes`: it is in `last_push["refused"]`, with the reason. The guard refuses those four things before
anything is rendered, so a refused change never reaches the router at all.

**Rollback:** none needed; nothing was sent.

## Stage 3: the first real push — a static route

The first feature to push is the one that changes the least about the router's behaviour: a static route.
`EDGEOS_FEATURE_STATIC_ROUTES=1` writes `protocols static route 198.19.0.0/24 next-hop 198.18.1.2`.
It is low risk: a wrong route sends traffic to the wrong next hop; it does not take the management access
away.

**Do this:**

1. Turn `EDGEOS_APPLY=1` **and** `EDGEOS_FEATURE_STATIC_ROUTES=1` on. Nothing else.
2. Restart the agent, and let it push.
3. Watch the log for the outcome.
4. **Save the configuration by hand** (see below).

**Verify:**

    docker compose logs -f dragoman
    # "edgeos: 1 change(s) committed and confirmed on 198.51.100.30"

    # on the router:
    show ip route static
    # the agent's route, with the description tag "dragoman:"

    show ip route
    # the route is in the running table

    show configuration commands | match 'protocols static'

**What the push does, in order** (`agent/edgeos_apply.py`): a read-only precheck, one transaction that arms the
revert and then commits, then the three checks, then the confirm, and **not** `save`:

| Step | What it is | What it proves |
|---|---|---|
| precheck | no revert is already scheduled, and the saved configuration is the running one | the router's revert (a reboot into the saved configuration) loses nothing but the push |
| arm, then `commit` | the router's own `vyatta-config-mgmt.pl --action commit-confirm --minutes 5` is armed first, checked, then the change is committed | the change is undoable by the router alone: in five minutes it reboots into the saved configuration unless it is confirmed |
| **the management session** | a new SSH session over the management address, with the agent's own key, and `show version` | the management access still works — the check a lock-out breaks |
| **the WAN gateway ping** | the router pings the gateway its default route points at | the router's own way out still works |
| **the DNS lookup** | the router resolves a name with its own resolver | the DNS forwarding still works |
| confirm | the scheduled revert is removed (`--action confirm`), and the job file is checked to be gone | only sent when all three checks passed, and only while the revert is still scheduled |

The same three checks run **before** the arm: if one fails then, nothing is armed and nothing is sent. All three
checks must pass. If one fails after the commit, the agent sends nothing more: the router's own timer undoes the
change and the push is reported as not confirmed
(`"committed but not confirmed (...); the router goes back to the configuration it had"`). **The router does that by
rebooting into its saved configuration: the WAN is down for the length of a boot.**

**The save is left to you.** The agent does not save. The push's report carries the exact line to run by hand — it is in `last_push["save_command"]`
— and the change is committed but not yet in the boot configuration. **An unsaved change does not survive a
reboot**: power-cycle the router before the save and it comes back with the configuration it had.

    # on the router, at the console or over SSH, as an administrator:
    save
    # "Saving configuration to '/config/config.boot'..."

    # or, as a user who is not root, the script the agent's report names:
    /opt/vyatta/sbin/vyatta-save-config.pl

**Rollback for this stage:**

* **The router undoes it by itself** if the push was not confirmed: five minutes after the commit it reboots into its
  saved configuration (which the precheck made the same as the running one before the push), with no confirm.
* **If it was confirmed but not saved**: a reboot brings back the configuration the router had, because
  `save` never ran. Rebooting is a clean rollback here.
* **If it was confirmed and saved**: the change is in `/config/config.boot`, and the rollback is the
  recovery path in the last section below (`load` of an older file, or `rollback N`).

**Turning the flag off again** is the other half of the rollback: with `EDGEOS_FEATURE_STATIC_ROUTES=0` the
agent stops writing that kind of object, and the router's own object stays where it is (the agent never
deletes a foreign object; the ownership rule is what says which objects are the agent's, and for a static route it
is the record, `edgeos-written.json`). To take the agent's routes off again, remove them in the controller first: the
agent deletes what the controller no longer has, while the flag is on.

## Stage 4: the DNS forwarding

`EDGEOS_FEATURE_DNS=1` writes `service dns forwarding listen-on 0.0.0.0` and the `name-server` list. Low
risk: a wrong forwarder breaks name resolution, and the third check of the commit-confirm flow is exactly
this.

**Do this:** same as stage 3, with `EDGEOS_FEATURE_DNS=1` (and `EDGEOS_APPLY=1`).

**Verify:**

    # on the router:
    show configuration | match dns
    # service dns forwarding, listen-on and the name-servers

    # from a client on the LAN:
    nslookup <a name> <the router's address>
    # the router's own resolver answers

    # the agent's own check, in the log:
    docker compose logs dragoman | grep "committed and confirmed"

**Rollback:** the same three ways as stage 3 — the router's own timer (if not confirmed), a reboot (if
confirmed and not saved), the recovery path (if confirmed and saved). And the flag goes back to `0`.

**One thing to watch.** The DNS forwarders are the router's own nameservers. If the controller's DNS
forwarders list is empty, the agent writes an empty list, and the router may end up with no forwarder at
all: the router's own DNS then does not answer, the third check of the commit-confirm flow fails, and the
push is rolled back by the router itself. Check the rendered commands in the dry run of stage 2 before
arming this flag.

## Stage 5: one DHCP static mapping

`EDGEOS_FEATURE_DHCP=1` writes the DHCP scopes and their static mappings:
`service dhcp-server shared-network-name LAN { subnet 198.18.2.0/25 { ... } }` and
`static-mapping NAME { ip-address ... mac-address ... }`. Medium risk: a wrong static mapping hands an
address to the wrong machine.

**Do this:** same as stage 3, with `EDGEOS_FEATURE_DHCP=1`. Push **one** mapping first, not the whole
scope.

**Verify:**

    # on the router:
    show configuration | match static-mapping
    # the mapping, with the description tag "dragoman:"

    show dhcp leases
    # the machine took the address

**Rollback:** the same three ways, plus one of its own: a static mapping is a *named* object, and the
ownership model says which named objects are the agent's — the description tag `dragoman:`. A mapping the
agent made can be removed by hand from the router's configuration and it is gone; a mapping somebody else
made is **foreign** and the agent never writes or deletes it. If the mapping went to the wrong machine,
delete it on the router, and the drift check will tell the controller and the agent that they disagree.

**The one thing this stage can break, and the guard catches it:** the DHCP scope of the **management**
VLAN. The devices on the management network, and the agent's own address, are served by that scope, so the
guard refuses a change to it — before anything is rendered. If the scope of the management VLAN comes up in
the dry run at all, the guard has not recognised it, and the push should not be armed.

## Stage 6: a port forward

`EDGEOS_FEATURE_PORT_FORWARDS=1` writes
`port-forward rule 5200 { description ... forward-to { address ... port ... } original-port ... protocol ... }`.
Medium risk: a wrong port forward exposes a service that was meant to be private, or breaks the service
that was meant to be reachable.

**Do this:** same as stage 3, with `EDGEOS_FEATURE_PORT_FORWARDS=1`. One rule first.

What is written, and what is not: only a destination NAT rule **on a WAN interface** is a port forward. A rule on a
LAN bridge (UniFi's "Redirect TCP/UDP traffic to port 53" is one) redirects the LAN's own traffic: it is not
written, and the dry-run's `skipped` list and the log name it. A forward is written with everything the controller's
rule says, or not at all: a rule with a limit on its source, a destination address, a negation or a protocol other than
tcp, udp or tcp_udp makes the whole feature refuse (no forward at all is written, because EdgeOS's `port-forward rule`
cannot hold the limit and the forward would be open to more than the controller's rule allows). Ports are a number, a
range or a list.

**Verify:**

    # on the router:
    show configuration | match port-forward
    # the rule, numbered 5200 (the agent's range), with the description tag "dragoman:"

    show firewall
    # the rule is in the WAN_IN set, as it must be

    # from outside (on the WAN, from a host that can reach it):
    nc -vz <the router's WAN address> <the forwarded port>

**Rollback:** the same three ways. A port forward is also the kind of rule that is **numbered** in the
agent's range (5200+), so it is the agent's own object and may be deleted by the agent; a rule numbered
5200 that does not carry the `dragoman:` tag is **foreign** and is never touched.

## Stage 7: the rest, one at a time, in this order

| Order | Flag | Risk | What it writes |
|---|---|---|---|
| 7.1 | `EDGEOS_FEATURE_FIREWALL=1` | medium | `firewall name WAN_IN { rule 5000 { ... } }` and the `WAN_LOCAL` set |
| 7.2 | `EDGEOS_FEATURE_NETWORKS=1` | high | `interfaces ethernet eth1 vif N { address 198.18.2.2/25 }` — the VLANs |
| 7.3 | `EDGEOS_FEATURE_NAT=1` | high | `service nat rule 5100 { type masquerade outbound-interface eth0 }` |
| 7.4 | `EDGEOS_FEATURE_WAN=1` | high | **nothing: it is a flag on a refusal.** The WAN's addressing is never written; the guard refuses it, always |

Each one is its own stage, with the same three steps: dry run, push, verify, save. The firewall before the
networks, because a firewall rule that is wrong can be undone by a rule that is right, while a VLAN that is
wrong takes the LAN with it. The NAT last, because it is the rule that makes the WAN work at all.

**7.1 The firewall.** The agent writes into the two EdgeOS rule sets, `WAN_IN` and `WAN_LOCAL`, and not
into UniFi's zones: this router has rule sets, not zones, so a zone object from the controller has nothing to
be written to and is refused with that reason.

A rule is written with **every** condition the controller's rule has, or the feature is refused as a whole and no
firewall rule is written: a rule without its conditions would match more than the controller's does (UniFi's "Allow
Established/Related Traffic" written as `accept all` would open the router to the internet). The agent writes the
action (accept, drop, reject), the protocol (all, tcp, udp, tcp_udp, icmp), the connection states (`state
established enable`, ...), a source and a destination address, and a source and a destination port (with tcp, udp or
tcp_udp). Anything else a rule says (a set of hosts, an interface, a negation, a rate limit, ICMP types, a target
other than accept, return, drop or reject) refuses the feature, and the reason names the rule and the key. A rule that
is switched off is left out. A rule for IPv6 only is not written (EdgeOS keeps IPv6 rules in `ipv6-name` sets, which
the agent does not touch) and is listed in the dry run's `skipped`.

    # on the router:
    show configuration | match firewall
    show firewall
    # the agent's rules, numbered 5000+, in the right rule set, tagged "dragoman:"

**7.2 The networks (the VLANs).** `interfaces ethernet eth1 vif N`. This is the highest-risk write in the
runbook, because it is the management interface that carries them. The untagged `eth1` and its own address
are guarded, and so is the DHCP scope of the management VLAN, but the VLAN interfaces that sit on `eth1`
(`eth1.20` and the rest) are **not** the management path: the agent's session runs on the untagged
interface, so a VLAN's address is an ordinary network the agent may manage. Push one VLAN, and check the
network's clients before the next.

    # on the router:
    show configuration | match vif
    show interfaces detail

**7.3 The NAT.** `service nat rule 5100 { type masquerade outbound-interface eth0 }`. The masquerade for the
WAN. Push it and check that the network's outbound traffic still works before the next stage; a missing
masquerade breaks the internet for everything behind the router, and the WAN gateway ping in the
commit-confirm checks does not see it (the router can reach the gateway without a masquerade; the clients
cannot reach the internet with the rule missing).

    # on the router:
    show configuration | match nat
    show nat statistics

    # from a client on the LAN:
    ping <a host on the internet>
    # the client's own traffic goes out

**7.4 The WAN.** `EDGEOS_FEATURE_WAN=1` writes **nothing**: it is a flag on a refusal. The WAN's addressing
is never written, whatever the flag says, because the router reaches the internet over `eth0` and a lock-out
there cannot be fixed from outside. The flag exists so the operator can turn the WAN's own settings on and
**see what the agent says about them**, without the agent ever touching `eth0`'s address.

So with the flag on and the push armed, the WAN is refused and the refusal is in
`last_push["refused"]`, with the guard's own reason:

    edgeos: wan was not pushed: the WAN's addressing is not changed by the agent: the router reaches the
    internet over eth0 and a lock-out there cannot be fixed from outside (a static WAN address is not pushed)

A controller config that asks for a **static** WAN address is refused too, and that refusal is the
agent's own, with the same reason. Either way the answer is the same: the agent will not write the WAN's
addressing.

The flag may stay at `0` forever. It is in the list because the code has it, and turning it on is the
way to see the refusal rather than a silent no-op.

**Note on the commands in this runbook.** Everything under `# on the router:` is a command the **operator**
runs at the console or over SSH, by hand. The agent's own read path runs a smaller set of commands
(`show configuration`, `show interfaces detail`, `show ip route`, `show arp`, `show dhcp leases`,
`show dhcp statistics`, `show hardware cpu`, `show system memory`, `show system uptime`,
`show ubnt offload`, `show version`), so a command in this runbook that the agent does not run — such as
`show firewall` or `show nat statistics` — is there for the operator's eyes, not for the agent's.

## The drift check, at every stage

The agent compares the router's configuration with what it last wrote (`edgeos-written.json`, see
[docs/edgeos.md](edgeos.md#drift-replacement-and-removal)) and with what the controller asks for now. It is read-only
until a push is made; a hand-made change is drift rather than something the agent does again by itself.

**Verify, at any stage:**

    # the agent's report, in the log:
    docker compose logs dragoman | grep -iE 'held|drift|deletion'

    # on the router, by hand:
    show configuration commands | match dragoman:
    # every object the agent owns, each with its "dragoman:" description (static routes have none: see the record)

    # the record, in the agent's state directory (the object count per kind):
    python3 -c "import json,collections;d=json.load(open('edgeos-written.json'));print(collections.Counter(k.split('|')[0] for k in d['objects']))"

**What it means.** A hand-made change to an object the agent owns is drift. The push **stops** and says so:

    edgeos: the push was held (1 object(s) the agent owns were changed by hand and the push is held: ...); nothing was sent to 198.51.100.30

and `last_push` carries `{"sent": False, "held": True, "drift": [...], "reason": ...}`. The operator decides: either the
controller's value is written over it (`EDGEOS_OVERRIDE=1`, recorded in the push's report), or the hand-made value is
adopted in the controller.

**What the push does with each object:**

| The router has | What the push does |
|---|---|
| nothing | writes the object |
| what the controller asks for | nothing is sent; with nothing left to send no revert is armed |
| what the agent wrote, and the controller changed it | replaces it (`delete` and `set` in one commit) |
| something else (changed by hand, or no record) | the push is **held** until the operator decides |
| an object of the agent's that the controller no longer has | deletes it, if it is still as the agent wrote it |

**The override is the dangerous setting.** `EDGEOS_OVERRIDE=1` writes the controller's value over a hand-made
change. On a router whose configuration somebody looks after by hand, that is the setting that turns a careful
change into a silent undo. Leave it at `0` and read the held push instead.

**Stage checks that follow from this** (each on the router you will test on):

1. After the first confirmed push of a feature, `edgeos-written.json` exists (mode 600) and has the objects.
2. Run the same config again: the log says `there was nothing to change`, and no revert is armed
   (`ls /var/run/confirm.job` is absent on the router).
3. Change the object in the controller (a forward's target port): one commit, `delete` then `set`, confirmed.
4. Remove it in the controller: the router no longer has it, and the record no longer has it.
5. Change one of the agent's objects by hand on the router: the next push is held with the object named.
6. For a static route, first make one by hand on the router with the same destination: the agent leaves it alone
   and says it is not the agent's; delete it by hand, and the agent writes its own.
7. With the write path off, change the config in the controller; turn the write path on and restart (or wait):
   the agent applies it by itself (`edgeos: the write path is on and the config given while it was off ...`).

## If the WAN is lost: the recovery

**This is the case the whole runbook is built around.** A change that took the management access away
cannot be fixed from outside, because the WAN is assumed unreachable. So the recovery is in this order, and
the console from stage 0 is what makes the first two possible.

**Step 1: the router's own timer, if the change was not confirmed.** The agent's push arms the router's
`commit-confirm` before it commits: unless the change is confirmed within five minutes, the router reboots into its
saved configuration, by itself. Nothing has to be done at all: wait five minutes plus a boot and the router is as it
was. This is why the push arms a revert and does not make a plain `commit`. **Do not power-cycle the router before the
timer has fired**: the scheduled job survives a reboot only as the saved configuration.

**Step 2: the console.** If the change *was* confirmed, the router is in the broken state and the way in is
the serial console or a laptop on the LAN:

    # at the console, in configuration mode:
    configure
    # the working configuration is what the agent wrote; the boot configuration is what was saved
    show system commit
    # the commit revisions, most recent first, with the comment and who made it

    # the differences between the running configuration and the one before:
    show system commit diff 1

**Step 3: where the saved configuration lives.** EdgeOS keeps three configurations, and the difference
between them is what decides how to recover:

| Configuration | Where it is | What it is |
|---|---|---|
| **boot/startup** | `/config/config.boot` | what the router loads when it boots |
| **active** | in memory | what the router runs now, including changes committed but not saved |
| **working** | in memory | changes that have not been committed at all |

The capture of 2026-12-24 shows the live configuration mount: `show system storage` reports
`none  240.0M  1.7M  238.3M  1%  /opt/vyatta/config`, with the working copies under
`/opt/vyatta/config/tmp/new_config_<pid>`.

**Step 4: restore `config.boot`.** The ways, in the order to try them:

**(a) Roll back to an earlier commit revision.** EdgeOS keeps a number of commit revisions, and
`rollback N` restores one of them. **The rollback requires a reboot** — the router asks
"Proceed with reboot?" and goes down:

    ubnt@edgerouter:~# configure
    [edit] ubnt@edgerouter# show system commit
    0   2026-12-25 09:14:02 by ubnt via cli    commit
    1   2026-12-25 09:11:40 by ubnt via cli    commit
    2   2026-12-25 08:52:10 by root via init   commit
    [edit] ubnt@edgerouter# rollback 1
    Proceed with reboot? [confirm][y]

**(b) Load an older configuration file and commit it.** If a copy of the configuration was saved under
another name, it can be loaded back and committed:

    ubnt@edgerouter:~# configure
    [edit] ubnt@edgerouter# load config.boot-before-the-change
    Loading configuration from '/config/config.boot-before-the-change'...
    Load complete. Use 'commit' to make changes active.
    [edit] ubnt@edgerouter# compare
    [edit] ubnt@edgerouter# commit-confirm 5
    # then confirm, and save

So it is worth taking a copy of the configuration **before** the first push, not after:

    [edit] ubnt@edgerouter# save config.boot-before-dragoman
    # "Warning: saving configuration to non-default location '/config/config.boot-before-dragoman'"

and a copy off the router, because the file is on the router and the router is what is broken:

    ubnt@edgerouter:~# ls -l /config/
    ubnt@edgerouter:~# cat /config/config.boot-before-dragoman > /tmp/backup.boot

**The copy off the router matters**: `/config/config.boot` holds the router's secrets (its keys and
certificates), so a copy is sensitive and belongs somewhere protected, not in a repository.

**(c) The archive ring buffer.** EdgeOS keeps compressed boot configurations in a ring buffer under
`/config/archive/` (`config.boot.0.gz` is the most recent). It is not what `rollback` uses, and a restore
from it does not need a reboot:

    ubnt@edgerouter:~# configure
    [edit] ubnt@edgerouter# load /config/archive/config.boot.0.gz
    [edit] ubnt@edgerouter# commit
    [edit] ubnt@edgerouter# save

**UNPROVEN-ON-HARDWARE**: this archive ring buffer and the `rollback N` revision list are **not** in the
captures of 2026-12-24 — the captures hold the running configuration, not the router's configuration
history. They come from Ubiquiti's own documentation of EdgeOS (the EdgeOS User Guide and the "EdgeRouter -
Archiving and Managing the Configuration Files" article in the Ubiquiti help centre), and nothing here has
been run against this router. Check what the router actually has before relying on it:

    ubnt@edgerouter:~# ls -l /config/archive/
    ubnt@edgerouter:~# show system commit

**(d) The physical reset, and what it costs.** The reset button clears the startup/boot configuration
(`config.boot`): the router comes back with the factory configuration, with the WAN's DHCP lease and
without the agent's configuration, its VLANs and its rules. On the CLI:

    sudo cp /opt/vyatta/etc/config.boot.default /config/config.boot

**After a reset the agent cannot log in**: the address it knows is the one that was just erased. Bring the
router's management address back by hand at the console, then re-adopt it in the controller and let the
seed run again (stage 1), and start the runbook from stage 2.

**Step 5: after any recovery, the controller's view and the router's no longer agree.** The agent's own
objects are gone with the configuration, so the next push would recreate them — which is the right thing,
but it is a push, so it goes through the dry run of stage 2 again. The drift check says so first: the
router's configuration now differs from the seed, and the difference is the recovery, not a mistake.

## The honest state of this runbook

**PROVEN-IN-LAB** (the agent's own tests, against the captured output of a real EdgeRouter Lite):

- the parsers, the seed, the translator, the ownership model, the guard, the drift check and the
  commit-confirm flow are exercised by the project's tests, against the recorded transcripts of the router
  of 2026-12-24;
- the rendered command sets parse back with the router's own parser (`agent/edgeos_config.py`);
- the controller's pushed config round trips through the whole flow
  (`tests/test_edgeos_controller.py`), and the device stays adopted over the inform cycles, over a
  controller restart and over an agent restart (`tests/replay.py`).

**EMULATED** (the project's harness, against no real device): the controller's own behaviour, which is
replayed from a recorded controller rather than a real one.

**UNPROVEN-ON-HARDWARE** (nothing has run it against the router or against a real controller):

- **every step of this runbook.** No stage has been run against a real router through the agent: not the
  seed, not the dry run, not one push, not one verify command, not one save;
- that the router accepts the `set` commands the translator builds (each is checked by the router's own parser only when
  a push runs), and that the `at` job fires and reboots the router into the saved configuration (stage 1b step 3).
  The three verification commands and the `sg vyattacfg` script path were run on the real router on 2026-12-29;
- that a whole transaction (arm, commit, confirm), which the agent runs with `sg vyattacfg`, is accepted by a router
  whose configuration files belong to the `vyattacfg` group (a `begin`/`end` script was run as group `vyattacfg`;
  no `commit` was);
- the router's configuration history: the commit revisions, the `rollback N` list and the
  `/config/archive/` ring buffer are not in the captures and have not been seen on this router;
- the controller's reaction to a UXG inform from a non-Ubiquiti device, and the shape of the udapi document
  a real 10.6.x controller sends.

**NOT DONE**:

- the VyOS container check of the command sets' syntax (no Docker on this machine);
- the scratch-controller run (no Docker, and no controller on this machine). The commands to run it are in
  **[testing.md](testing.md)** ("Lab controller").
