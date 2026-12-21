#!/usr/bin/env python3
"""Scrub recorded controller replies before they become test fixtures (tests/replay.py, docs/testing.md).

    python3 -I tools/sanitize-replies.py [--out DIR] FILE...

FILE is a `system_cfg` text (`.txt`, one key=value per line, as the agent keeps them under STATE_DIR/cfg/) or
replies as JSON (`.json`, one object) or JSON lines (`.jsonl`, the agent's messages.jsonl or a replay sequence).
Each is written to DIR (default: next to the input, with `.scrubbed` before the extension). One run maps
consistently across all its files, so a MAC or address that appears in two replies stays the same in both.

What is rewritten, in config texts and in every string of a reply:
  * MAC addresses -> 02:00:00:00:00:NN, numbered by first appearance;
  * IPv4 addresses -> 192.0.2.N (multicast, 0.0.0.0, netmasks and loopback stay);
  * secrets (any key naming a key, password, secret, token, hash or psk; `x_` fields) -> a placeholder of the
    same shape; device login hashes -> a SHA-512 crypt of the password `replay`, so the agent's login handling
    still has a real hash to work with;
  * ids (24-hex object ids, UUIDs, the site and controller ids) -> zero-based ids, numbered by first appearance;
  * the device name, site user names and the time zone -> fixed test values.
cfgversion values and the shape of every reply stay as recorded: the replay tests assert on them.
Read the output before committing it; a field this script does not know is left alone.
"""

import argparse
import json
import os
import re
import sys

MAC_RE = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HEX24_RE = re.compile(r"\b[0-9a-f]{24}\b")
SECRET_RE = re.compile(r"(pass|key|secret|token|hash|psk|^x_)", re.I)
REPLAY_HASH = "$6$rounds=5000$replay$"   # completed in Scrubber.__init__ (passlib), deterministic
FIXED = {
    "resolv.host.1.name": "usw-replay",
    "system.timezone": "UTC0", "locale.timezone": "UTC0",
}


class Scrubber:
    def __init__(self):
        self.macs, self.ips, self.ids = {}, {}, {}
        try:
            from passlib.hash import sha512_crypt
            self.login_hash = sha512_crypt.using(rounds=5000, salt="replay").hash("replay")
        except ImportError:
            sys.exit("passlib is needed (requirements-dev.txt)")

    def mac(self, m):
        real = m.group(0).lower().replace("-", ":")
        if real.startswith("ff:ff:ff") or real == "00:00:00:00:00:00":
            return m.group(0)
        n = self.macs.setdefault(real, len(self.macs) + 1)
        return f"02:00:00:00:{n >> 8:02x}:{n & 0xff:02x}"

    def ip(self, m):
        text = m.group(0)
        parts = [int(p) for p in text.split(".")]
        if max(parts) > 255 or parts[0] in (0, 127, 255) or 224 <= parts[0] <= 239 or text.startswith("192.0.2."):
            return text
        n = self.ips.setdefault(text, len(self.ips) + 1)
        return f"192.0.2.{n}"

    def ident(self, m):
        real = m.group(0).lower()
        n = self.ids.setdefault(real, len(self.ids) + 1)
        if "-" in real:
            return f"00000000-0000-4000-8000-{n:012x}"
        return f"{n:024x}"

    def string(self, s):
        s = MAC_RE.sub(self.mac, s)
        s = IP_RE.sub(self.ip, s)
        s = UUID_RE.sub(self.ident, s)
        return HEX24_RE.sub(self.ident, s)

    def cfg_line(self, line):
        key, sep, value = line.partition("=")
        if not sep or line.startswith("#"):
            return line
        k = key.strip()
        if k in FIXED:
            return f"{key}={FIXED[k]}"
        if re.fullmatch(r"users\.\d+\.name", k):
            return f"{key}={'nobody' if value == 'nobody' else 'replay'}"
        if re.fullmatch(r"users\.\d+\.password", k):
            return f"{key}={self.login_hash if value.startswith('$') else value}"
        if SECRET_RE.search(k) and value and value not in ("enabled", "disabled", "true", "false"):
            return f"{key}={'0' * 32 if re.fullmatch(r'[0-9a-fA-F]+', value) else 'replay-secret'}"
        if k.endswith((".anonymous_controller_id", ".anonymous_site_id", ".reporterid", ".siteid")):
            return f"{key}={UUID_RE.sub(self.ident, HEX24_RE.sub(self.ident, value))}"
        return f"{key}={self.string(value)}"

    def text(self, text):
        return "\n".join(self.cfg_line(l) for l in text.split("\n"))

    def obj(self, o, key=""):
        if isinstance(o, dict):
            return {k: self.obj(v, k) for k, v in o.items()}
        if isinstance(o, list):
            return [self.obj(v, key) for v in o]
        if isinstance(o, str):
            if "\n" in o and "=" in o:
                return self.text(o)   # mgmt_cfg, system_cfg inside a reply
            if key in ("system_cfg_saved", "time", "datetime", "server_time_in_utc", "cfgversion",
                       "cfgversion_before", "_type", "cmd"):
                return o
            if SECRET_RE.search(key) and o and o != "<redacted>":
                return "replay-secret"
            return self.string(o)
        return o


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()
    s = Scrubber()
    for path in args.files:
        with open(path) as fh:
            raw = fh.read()
        base, ext = os.path.splitext(os.path.basename(path))
        if ext == ".txt":
            out = s.text(raw)
        elif ext == ".jsonl":
            out = "".join(json.dumps(s.obj(json.loads(l))) + "\n" for l in raw.splitlines() if l.strip())
        else:
            out = json.dumps(s.obj(json.loads(raw)), indent=1) + "\n"
        dest = os.path.join(args.out, base + ext) if args.out else os.path.join(os.path.dirname(path),
                                                                               f"{base}.scrubbed{ext}")
        with open(dest, "w") as fh:
            fh.write(out)
        print(f"{path} -> {dest}")


if __name__ == "__main__":
    main()
