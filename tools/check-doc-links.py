"""Check the links and the anchors in the EdgeOS documents.

A link that points at a file that is not there, or at an anchor that is not a heading, is a broken link.
The project's own test does this for the README; this does it for the docs of the EdgeRouter backend.

    /workspace/staging/venv/bin/python tools/check-doc-links.py
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DOCS = [
    "docs/edgeos.md",
    "docs/edgeos-rollout.md",
    "docs/edgeos-design.md",
    "docs/edgeos-write.md",
    "docs/deploy.md",
    "docs/testing.md",
]


def slugs(path):
    """The heading anchors of a document, the way GitHub makes them."""
    with open(path) as fh:
        heads = re.findall(r"^#+ (.*)$", fh.read(), re.M)
    return [re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads]


def main():
    broken = 0
    for doc in DOCS:
        path = os.path.join(ROOT, doc)
        if not os.path.exists(path):
            print(f"MISSING FILE  {doc}")
            broken += 1
            continue
        with open(path) as fh:
            text = fh.read()
        for target, anchor in re.findall(r"\]\((?!https?:)([^)#]*)(?:#([^)]*))?\)", text):
            if target:
                resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            else:
                resolved = path
            if not os.path.exists(resolved):
                print(f"MISSING FILE  {doc} -> {target}")
                broken += 1
                continue
            if anchor and anchor not in slugs(resolved):
                print(f"MISSING ANCHOR  {doc} -> {target}#{anchor}")
                broken += 1
    if broken:
        print(f"{broken} broken link(s)")
        return 1
    print(f"OK: every link and anchor in {len(DOCS)} document(s) resolves")
    return 0


if __name__ == "__main__":
    sys.exit(main())
