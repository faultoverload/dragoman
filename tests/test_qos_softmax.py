import os
import unittest
from unittest import mock

from tests.util import fixture
import cisco
import cisco_drift as drift
import cisco_seed

PORTS_24 = cisco.expand_ports("Gi1/0/1-24,Te1/1/3-4")
CFG = cisco.parse_cfg(fixture("system_cfg_us24pro2_udm.txt"))


class QosSoftmaxTest(unittest.TestCase):
    def test_setting_parsed(self):
        self.assertIsNone(cisco.qos_softmax(""))
        self.assertEqual(cisco.qos_softmax("default"), 0)
        self.assertEqual(cisco.qos_softmax("1200"), 1200)
        for bad in ("99", "1201", "lots"):
            with self.assertRaises(ValueError):
                cisco.qos_softmax(bad)

    def test_environment_read(self):
        with mock.patch.dict(os.environ, {"CISCO_QOS_SOFTMAX": "1200"}):
            self.assertEqual(cisco.qos_softmax(), 1200)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(cisco.qos_softmax())

    def test_render(self):
        g = lambda sm: cisco.render(CFG, PORTS_24, softmax=sm)[0]["global"]
        self.assertFalse(any("softmax" in l for l in g(None)))
        self.assertIn("qos queue-softmax-multiplier 1200", g(1200))
        self.assertIn("qos queue-softmax-multiplier 100", g(0))

    def test_change_sends_only_the_line(self):
        old = cisco.render(CFG, PORTS_24, softmax=None)[0]
        new = cisco.render(CFG, PORTS_24, softmax=1200)[0]
        self.assertEqual(cisco.commands(new, old), ["qos queue-softmax-multiplier 1200"])
        self.assertEqual(cisco.commands(new, new), [])

    def test_drift_knows_the_ios_default(self):
        # IOS leaves the default (100) out of the running config.
        self.assertEqual(drift.family("qos queue-softmax-multiplier 1200")[1:], ("1200", "100"))
        # compare(wanted lines, the switch's lines)
        found = drift.compare(["lldp run", "qos queue-softmax-multiplier 1200"], ["lldp run"])
        self.assertTrue(any(d.key == "qos queue-softmax-multiplier" for d in found))
        self.assertFalse(drift.compare(["lldp run", "qos queue-softmax-multiplier 100"], ["lldp run"]))
        self.assertFalse(drift.compare(["qos queue-softmax-multiplier 1200"], ["qos queue-softmax-multiplier 1200"]))

    def test_hold_treats_it_as_harmless(self):
        d = drift.Diff("qos queue-softmax-multiplier: switch has 100, wanted 1200", "value",
                       key="qos queue-softmax-multiplier", have="100", want="1200")
        self.assertTrue(cisco_seed.harmless(d, {1, 20}))


if __name__ == "__main__":
    unittest.main()
