"""Check an examples/*.env file against the agent's own settings check.

    python3 tools/check-example-env.py examples/edgerouter.env

It reads the file the way docker compose's env_file does (KEY=VALUE, # comments),
and runs the agent's validate() on it. This is a tool, not a test.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
import settings  # noqa: E402


def read_env(path):
    """The file as an environment: KEY=VALUE lines, # comments and empty lines skipped."""
    env = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip()
    return env


def main():
    for path in sys.argv[1:]:
        env = read_env(path)
        errors, warnings = settings.validate(env)
        print(f"{path}: {len(errors)} error(s), {len(warnings)} warning(s)")
        for problem in errors:
            print(f"  ERROR: {problem}")
        for problem in warnings:
            print(f"  warn: {problem}")
        if errors:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
