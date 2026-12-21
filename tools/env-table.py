#!/usr/bin/env python3
"""Write the settings table into docs/deploy.md from agent/settings.py (between the env-table markers).

    python3 tools/env-table.py           # rewrite the table
    python3 tools/env-table.py --check   # exit 1 when the table is out of date (tests/test_settings.py does this too)
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
import settings  # noqa: E402

DOC = os.path.join(ROOT, "docs", "deploy.md")
START, END = "<!-- env-table:start -->\n", "<!-- env-table:end -->"


def render(text):
    head, sep, rest = text.partition(START)
    _, sep2, tail = rest.partition(END)
    if not sep or not sep2:
        raise SystemExit(f"{DOC}: env-table markers missing")
    return head + START + settings.markdown_table() + END + tail


def main():
    with open(DOC) as fh:
        text = fh.read()
    new = render(text)
    if "--check" in sys.argv[1:]:
        if new != text:
            print("docs/deploy.md: settings table out of date; run python3 tools/env-table.py")
            return 1
        return 0
    if new != text:
        with open(DOC, "w") as fh:
            fh.write(new)
        print("docs/deploy.md: settings table rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
