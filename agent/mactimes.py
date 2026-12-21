"""Learn times for the port MAC tables (docs/protocol.md, "MAC table times").

A UniFi switch reports two times per learned address: `age`, seconds since the last frame from it, and `uptime`,
seconds since it was learned on that port. The controller takes a wired client's "connected since" from `uptime`,
so an `uptime` that is always 0 makes every client look newly connected on every inform. A Catalyst's MAC table
has no learn time, so the agent keeps one: the first time it saw each (MAC, VLAN, port).

  * An entry that arrives with an `uptime` (a backend that knows it) is left alone and not tracked.
  * First sight of a key: learned now. Later sights: the remembered time. A key missing from a table is forgotten,
    so an address that aged out and came back, or moved port, starts again as on a real switch. A backend that
    could not read its MAC table must hand back its last good one, not an empty one.
  * `age` defaults to 0 (the switch holds the entry, so it was seen within its ageing time) and never exceeds
    `uptime`.
  * The times are kept in STATE_DIR/mac-learned.json (mode 0600, rewritten only when the set of keys changes), so
    an agent restart does not reset every client. An address present on both sides of a restart counts as
    continuous.

Ported from disunified's internal/informloop/learntimes.go (MIT, NOTICE).
"""

import json
import logging
import os
import time

log = logging.getLogger("fakeswitch")


class LearnTimes:
    def __init__(self, path=None):
        self.path = None
        self.learned = {}   # (mac, vlan, port_idx) -> unix seconds
        if path:
            self.load(path)

    def load(self, path):
        """Keep the times in `path` from now on, starting from what it holds."""
        self.path = path
        try:
            with open(self.path) as fh:
                rows = json.load(fh)
            self.learned = {(r["mac"], int(r["vlan"]), int(r["port"])): int(r["learned"]) for r in rows}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as exc:
            log.info("MAC learn times %s not loaded, starting afresh: %s", self.path, exc)
            self.learned = {}

    def _save(self):
        if not self.path:
            return
        rows = [{"mac": m, "vlan": v, "port": p, "learned": t} for (m, v, p), t in sorted(self.learned.items())]
        tmp = self.path + ".tmp"
        try:
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
                json.dump(rows, fh, indent=0)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.info("MAC learn times not saved (kept in memory): %s", exc)

    def apply(self, rows, now=None):
        """A copy of the port table with `uptime` and `age` on every MAC entry; the rows passed in are not changed
        (a backend may hand back the same rows again)."""
        now = int(time.time() if now is None else now)
        seen = {}
        out = []
        for row in rows:
            entries = row.get("mac_table")
            if not entries:
                out.append(row)
                continue
            row = dict(row)
            filled = []
            for e in entries:
                e = dict(e)
                if e.get("uptime") is None:
                    key = (str(e.get("mac", "")).lower(), int(e.get("vlan") or 0), int(row.get("port_idx") or 0))
                    seen[key] = self.learned.get(key, seen.get(key, now))
                    e["uptime"] = max(0, now - seen[key])
                e["age"] = min(max(0, int(e.get("age") or 0)), e["uptime"])
                filled.append(e)
            row["mac_table"] = filled
            out.append(row)
        if seen.keys() != self.learned.keys():
            self.learned = seen
            self._save()
        return out
