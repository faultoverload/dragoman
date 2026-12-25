"""Write the system-cfg fixture that matches the switch's own running config.

The controller names a network by its index and a port by its number; the switch's own settings are turned
into that form, so the test can show that a config that matches the switch is not pushed. The VLAN indices are
the order the VLANs are first seen in.

This is a tool, not part of the agent: it is run by hand when the fixtures change.
"""
import sys
sys.path.insert(0, 'agent')

VLAN_ORDER = [1, 10, 20, 30, 40]
INDEX = {vid: i + 1 for i, vid in enumerate(VLAN_ORDER)}

# The switch's own settings, port by port: (native, tagged, name, edge, guard). The guard is off on every port:
# the running config of the switch has no "spanning-tree bpduguard enable" on any of them. The tagged list is
# "ALL" for a trunk that was never narrowed, which is what IOS means by a trunk with no allowed-vlan line.
PORTS = {
    1: (10, (), "backup-host1", "enabled", "disabled"),
    2: (20, (), None, "enabled", "disabled"),
    3: (20, (), None, "enabled", "disabled"),
    4: (20, (), None, "enabled", "disabled"),
    5: (20, (), None, "enabled", "disabled"),
    6: (20, (), None, "enabled", "disabled"),
    7: (20, (), "Smart TV", "enabled", "disabled"),
    8: (10, (), None, "enabled", "disabled"),
    9: (20, (), None, "enabled", "disabled"),
    10: (20, (), None, "enabled", "disabled"),
    11: (20, (), None, "enabled", "disabled"),
    12: (20, (), None, "enabled", "disabled"),
    13: (10, (), None, "enabled", "disabled"),
    14: (10, (), "server-1", "enabled", "disabled"),
    15: (20, (), "small switch: desktop-1, desktop-2, 2 laptops", "enabled", "disabled"),
    16: (10, (), None, "enabled", "disabled"),
    17: (20, (30,), None, "auto", "disabled"),
    18: (20, (), None, "enabled", "disabled"),
    19: (20, (), None, "enabled", "disabled"),
    20: (20, (), None, "enabled", "disabled"),
    21: (20, (), None, "enabled", "disabled"),
    22: (10, (), None, "enabled", "disabled"),
    23: (10, "ALL", "trunk to SG300 gi7", "auto", "disabled"),
    24: (10, "ALL", "trunk to EdgeRouter eth1", "auto", "disabled"),
}

out = []
for vid in VLAN_ORDER:
    out.append(f"switch.vlan.{INDEX[vid]}.id={vid}")
    out.append(f"switch.vlan.{INDEX[vid]}.mode=untagged" if vid in (1, 10, 20) else
               f"switch.vlan.{INDEX[vid]}.mode=tagged")
    out.append(f"switch.vlan.{INDEX[vid]}.status=enabled")

for idx, (native, tagged, name, edge, guard) in PORTS.items():
    out.append(f"switch.port.{idx}.status=enabled")
    if name:
        out.append(f"switch.port.{idx}.name={name}")
    out.append(f"switch.port.{idx}.pvid={native}")
    out.append(f"switch.port.{idx}.stp.edge={edge}")
    if guard == "enabled":
        out.append(f"switch.port.{idx}.stp.bpdu_guard=enabled")
    for vid in VLAN_ORDER:
        # A trunk that was never narrowed carries every VLAN, and the controller says so by naming every VLAN
        # as tagged on it.
        carried = vid == native or tagged == "ALL" or vid in tagged
        if not carried:
            out.append(f"switch.vlan.{INDEX[vid]}.port.{idx}.mode=disabled")

out.append("switch.stp.status=enabled")
out.append("switch.stp.priority=4096")

with open("tests/fixtures/cisco12/system-cfg-matching.txt", "w") as fh:
    fh.write("\n".join(out) + "\n")
print("wrote", len(out), "lines")
