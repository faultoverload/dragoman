"""What the agent last wrote to the router, and the push it has sent and not heard the end of.

Two small files in the agent's state directory, both written with mode 0600 and both read back with no trust: a file
that cannot be read or parsed is the same as no file, and the checks that need it hold instead of guessing.

**The record** (`edgeos-written.json`). The objects the agent wrote in its last confirmed push, as the router has them
(read back after the confirm): firewall rules, NAT rules, port forwards and static routes. It is what lets the agent
tell three things apart that look the same on the router:

  * the controller changed an object (the router still has what the agent wrote: write the new version over it);
  * somebody changed it by hand (the router differs from what the agent wrote: the push is held);
  * the controller no longer has it (the agent wrote it before and the controller does not ask for it now: delete it).

Without a record the agent cannot say which of the first two it is, so an object that differs from what the controller
asks for holds the push, and nothing is deleted that the agent cannot show it wrote (a static route has no tag to
show it by: only the record says a route is the agent's).

**The pending push** (`edgeos-pending.json`). Written BEFORE the transaction is sent, and removed once the outcome is
known: confirmed, or stopped before the commit (a refused `set`, an arm that failed, a refused commit). A connection
that is lost while the script runs leaves it there, because the commit may have happened. Whoever finds it
(the next push, or the agent after a restart) does not send the same thing again: see `Pending.reconcile`.
"""

import hashlib
import json
import logging
import os
import time

log = logging.getLogger("dragoman.edgeos.record")

RECORD_FILE = "edgeos-written.json"
PENDING_FILE = "edgeos-pending.json"
UNAPPLIED_FILE = "edgeos-unapplied.json"

# The kinds the record holds. A kind that is not here is never deleted by the agent.
KINDS = ("firewall_rule", "nat_rule", "port_forward", "static_route")


def key(kind, scope, number):
    """The record's key of an object: its kind, the rule set it is in (or empty) and its number (a route's network and next hop)."""
    return f"{kind}|{scope or ''}|{number}"


def digest(commands):
    """The digest of a list of commands: what a push is called in the files, never the commands themselves."""
    return hashlib.sha256("\n".join(commands).encode()).hexdigest()


def _write_private(path, data):
    """Write a JSON file readable by the agent's user only, through a temporary file so a crash leaves the old one."""
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, sort_keys=True)
    os.replace(tmp, path)


def _read(path):
    """The JSON of a file, or None when it is missing, unreadable or not what it should be."""
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


class Record:
    """What the agent last wrote. `known` is False when there is no usable record: then nothing in it is trusted."""

    def __init__(self, directory=None):
        self.path = os.path.join(directory, RECORD_FILE) if directory else None
        self.objects = {}
        self.known = False
        data = _read(self.path) if self.path else None
        if data and isinstance(data.get("objects"), dict):
            self.objects = {str(k): v for k, v in data["objects"].items() if isinstance(v, dict)}
            self.known = True

    def get(self, kind, scope, number):
        """The fields the agent last wrote for an object, or None when the record does not have it."""
        item = self.objects.get(key(kind, scope, number))
        return None if item is None else item.get("fields") or {}

    def has(self, kind, scope, number):
        return key(kind, scope, number) in self.objects

    def adopt(self, entries):
        """Add objects to the record without touching the others: the agent knows it wrote them (a push whose answer was
        lost and that the router then shows it took)."""
        kept = dict(self.objects)
        for entry in entries:
            kept[key(entry["kind"], entry.get("scope"), entry["number"])] = {
                "description": entry.get("description"), "fields": entry.get("fields") or {}}
        return self._save(kept)

    def replace(self, kinds, entries):
        """Make the record say `entries` for the `kinds`, and leave the other kinds as they were.

        `entries` is a list of dicts with `kind`, `scope`, `number`, `description` and `fields`. The record is saved.
        A record that cannot be saved is not kept in memory either: the next push finds no record and holds.
        """
        kept = {k: v for k, v in self.objects.items() if k.split("|", 1)[0] not in kinds}
        for entry in entries:
            kept[key(entry["kind"], entry.get("scope"), entry["number"])] = {
                "description": entry.get("description"), "fields": entry.get("fields") or {}}
        return self._save(kept)

    def _save(self, objects):
        if not self.path:
            self.objects, self.known = objects, True
            return True
        try:
            _write_private(self.path, {"version": 1, "written": int(time.time()), "objects": objects})
        except OSError as exc:
            log.info("edgeos: what was written could not be recorded (%s); the next push will not know it", exc)
            return False
        self.objects, self.known = objects, True
        return True


class Pending:
    """A push that was sent and whose outcome the agent has not heard.

    `begin` is called right before the transaction goes out, `settle` when the outcome is known. If the agent finds a
    pending push it has not settled (a lost connection, a crash, a restart), `reconcile` says what to do about it.
    """

    # How long after a push was sent its outcome is certain, in seconds: the router's own revert (minutes) has run, or
    # the change was confirmed. The caller gives the revert window; this is the margin on top of it.
    MARGIN = 120

    def __init__(self, directory=None):
        self.path = os.path.join(directory, PENDING_FILE) if directory else None
        self.item = None
        data = _read(self.path) if self.path else None
        if data and data.get("digest"):
            self.item = data

    # What the push in flight is to leave on the router, set by the caller before it is sent: `present`, the objects
    # (`kind`, `scope`, `number`, `fields`) it writes, and `absent`, the keys of the objects it deletes. It is written
    # with the push, so that after a lost answer the router can be asked whether it took (`took`).
    expect = None

    def begin(self, commands, minutes, now=None):
        """Remember that this push is about to be sent. A push that cannot be remembered is not sent: returns False."""
        item = {"digest": digest(commands), "sent": int(time.time() if now is None else now),
                "minutes": minutes, "commands": len(commands), "expect": self.expect}
        if self.path:
            try:
                _write_private(self.path, item)
            except OSError as exc:
                log.info("edgeos: the push could not be remembered before it was sent (%s); it is not sent", exc)
                return False
        self.item = item
        return True

    def settle(self):
        """The outcome is known: forget the push."""
        self.item = None
        if self.path:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                log.info("edgeos: the pending push could not be forgotten (%s)", exc)

    def took(self, objects, same):
        """Whether the router has what the pending push was to leave: every object it wrote is there as it asked, and
        every one it deleted is gone. `objects` are the router's (agent/edgeos_plan.py, `router_objects`) and `same` the
        comparison of two sets of fields. A push written down without its expectation took nothing, as far as can be
        said: the caller holds the same commands."""
        expect = (self.item or {}).get("expect")
        if not expect:
            return False
        here = {key(o["kind"], o["scope"], o["number"]): o for o in objects}
        for want in expect.get("present") or []:
            have = here.get(key(want["kind"], want.get("scope"), want["number"]))
            if have is None or not same(have["fields"], want.get("fields")):
                return False
        return not any(k in here for k in expect.get("absent") or [])

    def waiting(self, now=None):
        """Seconds until the outcome of the pending push is certain, 0 when it is, None when nothing is pending."""
        if not self.item:
            return None
        now = time.time() if now is None else now
        due = self.item["sent"] + int(self.item.get("minutes") or 5) * 60 + self.MARGIN
        return max(0, due - now)


class Unapplied:
    """The controller's config the agent was given while the write path was off, so that turning it on applies it.

    The agent tells the controller a config is applied when `apply()` returns True, and does not offer it again until
    the controller sends another. With the write path off nothing was written, so the config is kept here and the
    backend applies it on its own when the write path is on (see EdgeOSBackend.tick).
    """

    def __init__(self, directory=None):
        self.path = os.path.join(directory, UNAPPLIED_FILE) if directory else None

    def keep(self, system_cfg):
        if not self.path:
            return
        try:
            _write_private(self.path, {"system_cfg": system_cfg, "kept": int(time.time())})
        except OSError as exc:
            log.info("edgeos: the config given while the write path was off could not be kept (%s)", exc)

    def take(self):
        """The kept config, or None."""
        data = _read(self.path) if self.path else None
        cfg = data.get("system_cfg") if data else None
        return cfg if isinstance(cfg, str) and cfg else None

    def clear(self):
        if self.path:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                log.info("edgeos: the kept config could not be removed (%s)", exc)
