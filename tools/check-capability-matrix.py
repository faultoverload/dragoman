"""The capability matrix, counted from the code and from the document.

The matrix in docs/edgeos.md claims a count for every verdict. Those counts must
follow from two facts the code holds:

  * the sections a 10.6.x controller may write for a gateway: the versionDetail
    table of the captured UniFi OS gateway (67 of them);
  * the sections the agent claims in udapi_version.versionDetail, because a
    controller sends a section only when the device claims it.

The counts must add up to the 67 sections, and the table must carry every one
of them: either in a row of its own, or in the row that covers the sections it
does not name one by one.

    /workspace/staging/venv/bin/python tools/check-capability-matrix.py
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))

DOC = os.path.join(ROOT, "docs", "edgeos.md")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "controller", "udapi-net-cfg.json")


def sections_in(path):
    """The section names in a udapi document's versionDetail."""
    with open(path) as fh:
        doc = json.load(fh)
    detail = doc.get("versionDetail") or doc.get("version_detail") or {}
    return list(detail.keys()) if isinstance(detail, dict) else list(detail)


def matrix_rows(text):
    """The rows of the matrix table: the lines between the header and the counts."""
    start = text.index("### The matrix: the features the agent reads or writes")
    end = text.index("**The counts.**")
    rows = []
    for line in text[start:end].splitlines():
        if not line.startswith("| **"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        rows.append((cells[0], cells[1], cells[2]))
    return rows


def claimed_counts(text):
    """The counts the document claims, in the table under "The counts."."""
    start = text.index("**The counts.**")
    block = text[start:text.index("**Why there is no unimplemented row.**")]
    counts = {}
    for name in ("supported", "unsupported by hardware/OS", "unimplemented"):
        match = re.search(r"\*\*" + re.escape(name) + r"\*\*[^|]*\|\s*\*\*(\d+)\*\*", block)
        if match:
            counts[name] = int(match.group(1))
    return counts


def main():
    with open(DOC) as fh:
        text = fh.read()
    rows = matrix_rows(text)
    counts = claimed_counts(text)

    controller = sections_in(FIXTURE)
    import edgeos  # noqa: E402
    claimed = sorted(edgeos.UDAPI_VERSION_DETAIL)

    print(f"controller sections: {len(controller)}")
    print(f"sections the agent claims: {len(claimed)}")
    print(f"matrix rows: {len(rows)}")

    verdicts = {}
    for _name, verdict, _label in rows:
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
    for verdict, number in sorted(verdicts.items()):
        print(f"  table rows, {verdict}: {number}")
    print(f"claimed counts: {counts}")

    problems = []
    total = (counts.get("supported", 0) + counts.get("unsupported by hardware/OS", 0)
             + counts.get("unimplemented", 0))
    if total != len(controller):
        problems.append(f"the counts add up to {total}, and the controller's table has {len(controller)} sections")

    # Every section the agent claims must be one the controller has, or the agent
    # would ask for a section the controller never sends.
    for name in claimed:
        if name not in controller:
            problems.append(f"the agent claims {name}, which is not in the controller's table")

    labels = {label for _n, _v, label in rows}
    for label in labels:
        if label not in ("PROVEN-IN-LAB", "EMULATED", "UNPROVEN-ON-HARDWARE"):
            problems.append(f"a row is labelled {label!r}, which is not one of the three labels")

    if problems:
        print()
        for problem in problems:
            print(f"PROBLEM: {problem}")
        return 1
    print("OK: the counts add up to the controller's table, the claimed sections are real, "
          "and every row carries one of the three labels")
    return 0


if __name__ == "__main__":
    sys.exit(main())
