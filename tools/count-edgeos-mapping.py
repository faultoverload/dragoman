"""Count the rows of the mapping table in docs/edgeos.md and their status.

The footer of the table states the counts; this checks them against the rows themselves.
Run from the repo root:  python3 tools/count-edgeos-mapping.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(HERE, "docs", "edgeos.md")


def rows(text):
    """The rows of the mapping table: the ones between the '## The mapping table' heading and the
    '### Counted' heading, minus the header row and the separator."""
    body = text.split("## The mapping table", 1)[1].split("### Counted", 1)[0]
    out = []
    for line in body.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 3:
            continue
        if set(cells[0]) <= set("-: "):        # the separator row
            continue
        if cells[0] == "Inform field":        # the header row
            continue
        out.append(cells)
    return out


def main():
    with open(DOC) as fh:
        text = fh.read()
    table = rows(text)
    measured = [r for r in table if "measured" in r[2]]
    assumed = [r for r in table if "assumed" in r[2]]
    both = [r for r in table if "measured" in r[2] and "assumed" in r[2]]
    neither = [r for r in table if "measured" not in r[2] and "assumed" not in r[2]]
    print(f"rows: {len(table)}")
    print(f"measured: {len(measured)}")
    print(f"assumed: {len(assumed)}")
    for r in both:
        print(f"  BOTH: {r[0]}")
    for r in neither:
        print(f"  NEITHER: {r[0]} -> {r[2]}")
    # The footer, as it stands.
    m = re.search(r"\*\*Measured: (\d+) rows\. Assumed: (\d+) rows\.\*\*", text)
    if not m:
        print("no footer found")
        return 1
    print(f"footer says: measured {m.group(1)}, assumed {m.group(2)}")
    ok = (int(m.group(1)) == len(measured) and int(m.group(2)) == len(assumed)
          and not both and not neither)
    print("MATCHES" if ok else "DOES NOT MATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
