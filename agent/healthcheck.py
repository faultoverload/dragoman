#!/usr/bin/env python3
"""The image's HEALTHCHECK (docs/deploy.md, "Health"): healthy while the agent's inform loop runs and its switch is
served.

The loop writes STATE_DIR/heartbeat once per inform cycle (fakeswitch.beat), whatever the controller answers. This
fails (exit 1) when the file is missing or older than HEARTBEAT_MAX_AGE seconds (default 300): the loop is stuck or
the agent never got past its start; and when the heartbeat names a problem with the switch behind the agent (out of
reach for longer than CISCO_STALE_MAX, its pinned identity refused). A controller that does not answer leaves the
container healthy; the printed line (shown by `docker inspect`) says how the last inform went and when one was last
answered.
"""

import json
import os
import sys
import time


def main():
    path = os.path.join(os.environ.get("STATE_DIR", "/state"), "heartbeat")
    try:
        max_age = int(os.environ.get("HEARTBEAT_MAX_AGE", "300"))
    except ValueError:
        max_age = 300
    now = time.time()
    try:
        age = now - os.stat(path).st_mtime
        with open(path) as fh:
            beat = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"no heartbeat ({exc.__class__.__name__}: {path})")
        return 1
    last = beat.get("last_answered")
    answered = f"{int(now - last)} s ago" if isinstance(last, int) else "never"
    problem = beat.get("problem")
    print(f"loop {int(age)} s ago, last inform {beat.get('inform')}, last answered {answered}"
          + (f"; PROBLEM: {problem}" if problem else ""))
    return 0 if age <= max_age and not problem else 1


if __name__ == "__main__":
    sys.exit(main())
