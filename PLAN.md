# Plan for t_321e1246 — dragoman backend: Cisco 3750G on IOS 12.2

## Starting state (salvaged from attempt 2)
- Branch `feat/cisco-ios12-3750g-backend`, cherry-pick of aa5f712 (was on the edgeos branch).
- Modules: agent/cisco12.py, cisco12_cli.py, cisco12_cfg.py, cisco12_parse.py
- Fixtures: tests/fixtures/cisco12/*.txt (synthetic, marked as such)
- Tests: tests/test_cisco12.py — 44 tests, 5 failures + 4 errors

## Gaps found (audit against the card's definition of done)
1. Test failures: parse() keys VLANs by UniFi index not VLAN id; port_vlans falls back to
   VLAN default mode for ports the controller says nothing about; cli.render() does not
   do what a terminal does with \r; the "nothing to change" test asserts a message the
   base class logs as "translator: nothing to change on ...".
2. Missing feature parity vs docs/cisco.md:
   - read: no memory, no port speed/duplex *config* read back, no err-disable,
     no storm control, no port-security, no LAG read into the inform
   - write: no port-channel / channel-group, no mirror, no storm control, no
     port isolation, no port-security, no forced speed/duplex, no jumbo, no LAG
   - write path is not wired at all: no `configure terminal` session test, no rollback
   - drift detection: not proven
3. No emulator with recorded transcripts beyond the SSH server stub.
4. docs/cisco12.md is a placeholder — must be written in the docs/cisco.md style.
5. No capability matrix.
6. No deploy example (compose snippet) + rollout runbook.
7. No integration test against the lab controller.
8. No lint/type pass.
9. Phase 2 (real read-only captures) needs a block with the exact commands.

## Work plan
A. Fix the failing tests and the parse/render bugs; make the suite green.
B. Extend the read path: memory, err-disable, storm control, port-security, LAG, speed/duplex config.
C. Extend the write path: LAG/channel-group, mirror, storm control, port isolation,
   port-security, forced speed/duplex, jumbo frame size.
D. Write the emulator with transcripts (tests/emulator/ + fixtures), covering config mode.
E. Tests: unit, protocol, emulator, guard (management VLAN / AP uplink), drift.
F. docs/cisco12.md in the project's measured style, with the capability matrix.
G. deploy example + rollout runbook; env table regeneration.
H. Lint/type pass the project uses.
I. Commit in small conventional commits; push branch; block for Phase 2 captures.
