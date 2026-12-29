"""Synthetic Easy Smart tables. No device dumps or network access."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import tests.util  # noqa: F401  # isort: skip

from contextlib import nullcontext

import backends
import tplink
import tplink_traffic as traffic
import tplink_v2 as v


def pages():
    data = [f"0 6 {i} 0 {2 * i} 1" for i in v.PORTS]
    return {
        "SystemInfoRpm.htm": "TL-SG1024DE 2.0 Build 20151221 02:00:00:00:00:01",
        "PortSettingRpm.htm": 'var tmp_info="' + ("0 1 1 0 0 0 " * 24) + '"',
        "PortStatisticsRpm.htm": 'var tmp_info="'
        + " ".join(data[:16])
        + '"; var tmp_info2="'
        + " ".join(data[16:])
        + '"',
    }


class LegacyTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.rows, _ = v.read_ports(pages().__getitem__)

    def backend(self, read_only=False):
        with (
            patch.dict(
                os.environ,
                TPLINK_DRIVER="sg1024de-v2",
                TPLINK_HOST="switch.example",
                TPLINK_UPLINK="3",
                TPLINK_APPLY="0",
                TPLINK_READ_ONLY=str(int(read_only)),
            ),
            patch.object(tplink, "login", return_value=("", "")),
        ):
            return backends.make("tplink", str(self.root))

    def test_pages(self):
        switch = self.backend()
        with patch.object(switch.web, "visit", return_value=nullcontext(pages().__getitem__)):
            rows = switch.read_state()[0]
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows[16]["rx_packets"], 34)
        self.assertEqual(rows[-1]["rx_errors"], 1)
        self.assertTrue(switch.apply(""))
        self.assertFalse(switch.apply_enabled)
        with self.assertRaises(PermissionError):
            switch.push(None, None)

    def test_bad_pages(self):
        switch = self.backend()
        for key in pages():
            data = pages()
            data[key] = ""
            with (
                patch.object(switch.web, "visit", return_value=nullcontext(data.__getitem__)),
                self.assertRaises(ValueError),
            ):
                switch.read_state()

    def test_allowlist(self):
        web = self.backend().web
        for path in ("/PortSettingRpm.htm?change=1", "/Vlan8021QRpm.htm", "/savingconfig.cgi"):
            with self.assertRaises(ValueError):
                web._request("GET", path)

    def test_snmp(self):
        response = Mock(returncode=0, stdout=b"wire\nexample\n1\n1000\n100\n200\n0\n0\n0\n0\n")
        with (
            patch.dict(os.environ, TPLINK_PEER="peer.example", TPLINK_PEER_INDEX="6", TPLINK_PEER_NAME="wire"),
            patch("subprocess.run", return_value=response) as run,
        ):
            self.assertEqual(traffic.peer(1000)["rx_bytes"], 100)
            self.assertIn("authPriv", run.call_args.args[0])
            with self.assertRaises(ValueError):
                traffic.peer(100)

    def test_estimates(self):
        path = self.root / "sample"
        self.rows[2].update(rx_bytes=100, tx_bytes=200)
        traffic.update(self.rows, {"time": 1, "rx_bytes": 100, "tx_bytes": 200}, path, v.save, 3)
        for row in self.rows:
            row["rx_packets"] += 10
            row["tx_packets"] += 20
        traffic.update(self.rows, {"time": 31, "rx_bytes": 1100, "tx_bytes": 4200}, path, v.save, 3)
        self.assertEqual(self.rows[2]["rx_bytes"], 100)
        self.assertEqual(self.rows[-1]["rx_bytes"], 2000)
        self.assertEqual(self.rows[-1]["tx_bytes"], 2000)
        traffic.update(self.rows, None, path, v.save, 3)
        self.assertIsNone(json.loads(path.read_text())["last"])
        self.assertEqual(self.rows[-1]["rx_bytes"], 2000)

    def test_bad_samples(self):
        self.assertIsNone(traffic.packets(123, 1, 100, 10))
        self.assertEqual(traffic.packets(2**32 - 2, 1, 100, 10), 3)
        self.assertIsNone(traffic.packets(1, 10**9, 10, 1))

    def test_login_file(self):
        path = self.root / "input"
        with patch.dict(os.environ, TPLINK_LOGIN_FILE=str(path)):
            path.write_text("first\nsecond\n")
            self.assertEqual(tplink.login(), ["first", "second"])
            path.write_text("first\n")
            with self.assertRaises(ValueError):
                tplink.login()

    def test_local_samples_are_opt_in(self):
        switch = self.backend()
        with patch.dict(os.environ, {}, clear=True):
            switch.telemetry(self.rows)
            self.assertFalse(list(switch.root.iterdir()))
            os.environ["TPLINK_LOCAL_SAMPLES"] = "1"
            switch.telemetry(self.rows)
            self.assertEqual({p.name for p in switch.root.iterdir()}, {"latest.json", "history.jsonl"})

    def test_peer_gap_repeats_totals(self):
        switch = self.backend()
        first = {"time": 1, "rx_bytes": 100, "tx_bytes": 200}
        last = {"time": 90, "rx_bytes": 3000, "tx_bytes": 5000}
        with (
            patch.dict(os.environ, {"TPLINK_PEER": "peer.example", "TPLINK_TRAFFIC_ESTIMATE": "1"}, clear=True),
            patch.object(traffic, "peer", side_effect=[OSError(), first, OSError(), last]),
            self.assertLogs(v.log),
        ):
            for expected in [None, 100, 100, 3000]:
                rows, _ = v.read_ports(pages().__getitem__)
                switch.telemetry(rows)
                self.assertEqual(rows[2].get("rx_bytes"), expected)
                if expected is not None:
                    self.assertEqual(rows[2]["tx_bytes"], 5000 if expected == 3000 else 200)
                self.assertEqual(rows[0].get("rx_bytes", 0), 0)
            self.assertEqual([p.name for p in switch.root.iterdir()], ["estimates.json"])

    def test_bad_estimates_recover(self):
        path = self.root / "estimates.json"
        sample = {"time": 1, "rx_bytes": 100, "tx_bytes": 200}
        for data in (b"{", b"[]", b"null", b"\xff", b'{"uplink":3,"totals":[1]}'):
            path.write_bytes(data)
            with self.assertLogs(traffic.log) as caught:
                traffic.update(self.rows, None, path, v.save, 3)
                traffic.update(self.rows, None, path, v.save, 3)
                traffic.update(self.rows, sample, path, v.save, 3)
            self.assertEqual(len(caught.output), 1)
            self.assertTrue(traffic.valid_state(json.loads(path.read_text())))
            self.assertEqual(self.rows[0]["rx_bytes"], 0)
