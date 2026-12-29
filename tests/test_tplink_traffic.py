import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import tests.util  # noqa: F401  # isort: skip

import tplink_traffic as e
from tplink_v2 import save


def rows(n):
    return [
        {
            "port_idx": i,
            "up": i != 4,
            "enable": True,
            "speed": 1000 if i == 24 else 100,
            "rx_packets": 10 * n,
            "tx_packets": 20 * n,
        }
        for i in range(1, 25)
    ]


def raw(n):
    return {"time": 40 * n, "rx_bytes": 2000 * n, "tx_bytes": 12000 * n}


def advance(state, n):
    return e.step(state, e.sample(rows(n), raw(n)), 300)


class Traffic(unittest.TestCase):
    def test_reverse_direction(self):
        state = advance(advance({}, 1), 2)
        self.assertEqual(state["mean"], [200, 600])
        self.assertEqual(state["totals"][0], [6000, 4000])
        self.assertEqual(state["totals"][3], [0, 0])
        r = rows(2)
        r[-1].update(raw(2))
        saved = r[-1].copy()
        e.publish(r, state)
        self.assertEqual(saved, r[-1])
        self.assertEqual(len(state["totals"]), 23)

    def test_reset_gap_duplicates(self):
        st = advance(advance({}, 1), 2)
        for n in (1, 2, 10):
            self.assertEqual(advance(st, n)["totals"], st["totals"])
        self.assertEqual(e.packets(12345, 0, 100, 30), None)
        self.assertEqual(e.packets(2**32 - 10, 20, 100, 30), 30)
        self.assertIsNone(e.packets(0, 200000000, 100, 1))

    def test_window_and_cap(self):
        state = advance(advance({}, 1), 2)
        now = e.sample(rows(3), raw(3))
        now["ports"][0][1] = 5000020
        now["octets"][0] += 2000
        state = e.step(state, now, 60)
        self.assertEqual(state["mean"][0], 333.333)
        self.assertEqual(state["totals"][0][0], 500006000)

    def test_persistence_and_outage(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "state.json"
            for n in [1, 2, None, 4, 5]:
                r = rows(n or 3)
                e.update(r, raw(n) if n else None, p, save, 24)
                self.assertEqual(r[0]["rx_bytes"], 0 if n == 1 else 12000 if n == 5 else 6000)
                self.assertNotIn("rx_bytes", r[-1])
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_off(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(e.enabled())
