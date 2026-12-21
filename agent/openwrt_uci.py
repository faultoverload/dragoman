"""UCI batch text for the OpenWrt backend (docs/openwrt.md): what `uci batch` reads.

Every section the translators write is named `unifi_<what>`, so a full desired state can replace exactly what the
agent owns and leave the rest of /etc/config/network alone. A section is deleted and written again whole, so an
option that is no longer wanted does not survive; the delete of a section that does not exist yet is expected to
fail quietly (`uci -q batch`).
"""

import re

PREFIX = "unifi_"
CONFIG = "network"


def quote(value):
    """A UCI value in single quotes. The values written here are numbers, interface names and fixed words; anything
    that would end the quoting is a bug in the caller."""
    text = str(value)
    if "'" in text or "\n" in text:
        raise ValueError(f"not a UCI value: {text!r}")
    return f"'{text}'"


def section(name, kind, options):
    """Lines that replace the network section `unifi_<name>` of type `kind`. `options` is a list of (option, value)
    in the order written; a list value becomes one add_list line per item, None leaves the option out."""
    full = f"{CONFIG}.{PREFIX}{name}"
    lines = [f"delete {full}", f"set {full}={kind}"]
    for key, value in options:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            lines += [f"add_list {full}.{key}={quote(v)}" for v in value]
        else:
            lines.append(f"set {full}.{key}={quote(value)}")
    return lines


def owned(batch):
    """The section names (without the config) a batch writes."""
    return sorted(set(re.findall(rf"(?m)^set {CONFIG}\.({PREFIX}\w+)=", batch)))


def stale(batch, existing):
    """Delete lines for the agent's sections on the switch (`existing`: section names as `uci show network` lists
    them) that the batch does not write: a VLAN that is gone from the controller, say."""
    keep = set(owned(batch))
    return [f"delete {CONFIG}.{name}" for name in sorted(set(existing)) if name.startswith(PREFIX) and name not in keep]
