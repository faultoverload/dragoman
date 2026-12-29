"""Shared helpers for the unit tests: run with `python3 -m unittest discover -s tests -t .` from the repo root."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def fixture(name):
    with open(os.path.join(FIXTURES, name)) as fh:
        return fh.read()


def no_ssh_gap():
    """The SG300 backend leaves 3 s between connections to its switch (a real SG300 answers a faster one with text).
    The tests talk to an emulator on 127.0.0.1, which has no such habit, and would pay the 3 s at every connect."""
    import sg300
    sg300.SSH_GAP = 0.0


no_ssh_gap()
