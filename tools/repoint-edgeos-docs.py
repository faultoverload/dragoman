"""Repoint the code's references to the two old EdgeOS pages at the merged one.

The design and the write path were merged into docs/edgeos.md, and the two old pages are now
pointers. A reference in the code to "docs/edgeos-design.md" therefore points at a page that
says "this page has moved", which is a dead end for whoever is reading the code.

    /workspace/staging/venv/bin/python tools/repoint-edgeos-docs.py
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = "docs/edgeos-design.md"
NEW = "docs/edgeos.md"


def main():
    changed = []
    for name in sorted(os.listdir(os.path.join(ROOT, "agent"))):
        if not name.endswith(".py"):
            continue
        path = os.path.join(ROOT, "agent", name)
        with open(path) as fh:
            text = fh.read()
        if OLD not in text:
            continue
        new_text = re.sub(re.escape(OLD), NEW, text)
        with open(path, "w") as fh:
            fh.write(new_text)
        changed.append(name)
        print(f"agent/{name}: {text.count(OLD)} reference(s) repointed")
    if not changed:
        print("nothing to repoint")
    return 0


if __name__ == "__main__":
    sys.exit(main())
