"""The controller's blocked clients (docs/protocol.md, "Blocked clients").

UniFi's client Block reaches a switch two ways: every `setparam` carries `blocked_sta`, the MACs of all blocked
clients (lowercase with colons, joined by a newline, "" for none), and a Block or Unblock also sends
`{"_type": "cmd", "cmd": "block-sta" | "unblock-sta", "mac": ...}` at the device's next inform, which is the only
timely signal when no config is due (an Unblock's setparam came minutes later in the lab). The list is kept in
STATE_DIR/blocked-sta.json, so a restart keeps it. Until a setparam has said what the list is, `known` is False
and a backend leaves the switch's own drop entries alone.
"""

import json
import logging
import os
import re

log = logging.getLogger("fakeswitch")


def parse(text):
    """(sorted unique MACs as aa:bb:cc:dd:ee:ff, refused entries) from a blocked_sta value. Newlines, commas and
    spaces separate. Refused: anything that is not a MAC, and group (multicast or broadcast) or all-zero
    addresses, which no client has and a switch cannot drop by source."""
    macs, refused = set(), []
    for item in re.split(r"[\s,]+", text or ""):
        if not item:
            continue
        h = re.sub(r"[:.\-]", "", item.lower())
        if not re.fullmatch(r"[0-9a-f]{12}", h) or int(h[1], 16) & 1 or h == "0" * 12:
            refused.append(item)
            continue
        macs.add(":".join(h[i:i + 2] for i in range(0, 12, 2)))
    return sorted(macs), refused


class Blocklist:
    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, "blocked-sta.json")
        self.macs, self.known = [], False
        try:
            with open(self.path) as fh:
                self.macs = parse("\n".join(json.load(fh)["macs"]))[0]
            self.known = True
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def replace(self, text):
        """The whole list from a setparam's blocked_sta; True when it changed."""
        macs, refused = parse(text)
        for r in refused:
            log.info("blocked client %r refused: not a unicast MAC", r[:40])
        return self._set(macs)

    def block(self, mac, on=True):
        """One client from a block-sta (on) or unblock-sta command; True when the list changed. A command arriving
        before any setparam has said what the list is still counts: it is the controller's newest word."""
        macs, refused = parse(mac if isinstance(mac, str) else "")
        if refused or not macs:
            log.info("%s-sta with %r ignored: not a unicast MAC", "block" if on else "unblock", str(mac)[:40])
            return False
        new = set(self.macs) | set(macs) if on else set(self.macs) - set(macs)
        return self._set(sorted(new))

    def _set(self, macs):
        changed = macs != self.macs or not self.known
        self.macs, self.known = macs, True
        if changed:
            tmp = self.path + ".tmp"
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
                json.dump({"macs": macs}, fh)
            os.replace(tmp, self.path)
            log.info("blocked clients: %s", ", ".join(macs) or "none")
        return changed
