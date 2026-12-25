"""Extract the top-level section names and the versionDetail table from the captured udapi document.

The captured document is the `udapi-net-cfg.json` of a UniFi OS gateway (the gist
https://gist.github.com/rickmark/bad4632e0daaead193353547157f486c), read during this card. It is the
ground truth for what a controller sends a gateway, and it is what the capability matrix in
docs/edgeos.md is counted from.

This script is a tool, not a test: it prints the two lists the docs need.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CAPTURE = os.path.join(HERE, "..", "tests", "fixtures", "controller", "udapi-net-cfg.json")


def main():
    with open(CAPTURE) as fh:
        text = fh.read()
    # The capture is the raw file off the gateway, which starts with a shell prompt and ends with
    # one; the document itself is the JSON between them.
    start = text.index("{")
    end = text.rindex("}") + 1
    doc = json.loads(text[start:end])
    print("TOP-LEVEL SECTIONS")
    for name in sorted(doc):
        if name == "versionDetail":
            continue
        kind = type(doc[name]).__name__
        size = len(doc[name]) if isinstance(doc[name], (list, dict)) else ""
        print(f"  {name:32s} {kind:6s} {size}")
    print()
    print("VERSION DETAIL (the sections a controller can write)")
    detail = doc.get("versionDetail") or {}
    for name in sorted(detail):
        print(f"  {name:32s} {detail[name]}")
    print()
    print(f"{len(detail)} sections in the versionDetail table")
    return 0


if __name__ == "__main__":
    sys.exit(main())
