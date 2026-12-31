"""Synthetic firmware with independently mutable port, VLAN, rate and mirror tables."""

import os
import tempfile
import unittest
from contextlib import nullcontext
from copy import deepcopy
from unittest.mock import patch
from urllib.parse import parse_qs

import tests.util  # noqa: F401  # isort: skip

import polled
import tplink
import tplink_v2_write as w

from tests.test_portcfg import NETS, cfg
from tests.test_tplink_v2 import pages


class Firmware:
    writable = True

    def __init__(self):
        self.data = pages()
        self.data.update(
            {
                "Vlan8021QRpm.htm": """var portNum=24;var qEnable=1;var qVIDs=[1,20,30];var qVNames=['Default','A','B'];
            var pTrukIDs=[0];var qVTagMems_str=['--','3','3'];var qVTagMems_map=[0,4,4];
            var qVUnTagMems_str=['1-24','--','--'];var qVUnTagMems_map=[0,0,0];""",
                "Vlan8021QPvidRpm.htm": f"var PVIDs={[0] + [1] * 24};var pTrukIDs=[0];",
                "PortMirrorRpm.htm": "var mirroringport=0;mirror_enabled_set.state.value=0;var ingEnable =0;var egrEnable =0;",
                "QosBandWidthControlRpm.htm": 'var tmp_info="' + ",".join(["0"] * 72) + '"',
            }
        )
        self.rows, self.raw = w.snapshot(self.data.__getitem__)
        self.raw["limits"][6][0] = 512
        self.rows[6]["up"] = False
        self.events = []
        self.fail = None
        self.backup = "x" * 4664

    def visit(self):
        return nullcontext(self.data.__getitem__)

    def snapshot(self, get):
        return self.rows, deepcopy(self.raw)

    def vlan(self, get):
        return {k: deepcopy(self.raw[k]) for k in ("plain", "tag", "names", "pvid", "dot1q", "lag")}

    def change(self, url, fields=None):
        path, _, query = url.partition("?")
        self.events.append(path)
        if path == self.fail:
            self.fail = None
            raise ValueError("simulated failure")
        if path == "/Config.cfg":
            return self.backup
        if path == "/savingconfig.cgi":
            return 'tip="Operation successful."'
        q = {k: v[0] for k, v in parse_qs(query).items()}
        if path == "/vlan_8021q_based_set.cgi":
            self.raw["names"][q["qvlanid"]] = q["qvlanname"]
            for key, code in (("plain", "0"), ("tag", "1")):
                self.raw[key][q["qvlanid"]] = [i for i in w.PORTS if q[f"tag_{i}"] == code]
        elif path == "/vlan_port_pvid_set.cgi":
            i = int(next(v for k, v in q.items() if k.startswith("portSelect_")))
            self.raw["pvid"][i - 1] = int(q["Pvid"])
        elif path == "/port_setting.cgi":
            self.raw["ports"][fields["portid"] - 1][:3] = [fields[k] for k in ("state", "speed", "flowcontrol")]
        elif path == "/qos_bandwidth_set.cgi":
            self.raw["limits"][fields["portid"] - 1] = [fields[k] for k in ("igrRate", "egrRate")]
        elif path == "/mirror_enabled_set.cgi":
            self.raw["mirror"]["dest"] = fields.get("mirroringport")
        elif path == "/mirrored_enabled_set.cgi":
            for key, field in (("rx", "ingressState"), ("tx", "egressState")):
                self.raw["mirror"][key] = [fields["mirroredport"]] if fields[field] else []
        else:
            raise AssertionError(path)


def message(changes=None, nets=NETS):
    data = {
        i: {"opmode": "switch", **({} if i == 3 else {f"@{j}": "exclude" for j in range(2, len(nets) + 1)})}
        for i in w.PORTS
    }
    for i, edits in (changes or {}).items():
        data[i].update(edits)
    return cfg(data, nets=nets)


class Writes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        with (
            patch.dict(
                os.environ,
                TPLINK_DRIVER="sg1024de-v2",
                TPLINK_HOST="switch.example",
                TPLINK_UPLINK="3",
                TPLINK_APPLY="1",
                TPLINK_READ_ONLY="0",
                TPLINK_PROTECT="9",
                FIRST_PUSH="hold",
            ),
            patch.object(tplink, "login", return_value=("", "")),
        ):
            self.switch = tplink.create_backend(temp.name)
        self.device = Firmware()
        self.vlan_reader = w.vlan_table
        self.switch.web = self.device
        self.original = deepcopy(self.device.raw)
        for key, fn in (("snapshot", self.device.snapshot), ("vlan_table", self.device.vlan)):
            self.enterContext(patch.object(w, key, fn))
        self.assertIs(type(self.switch).apply, polled.PolledBackend.apply)
        self.assertTrue(self.switch.apply(message()))
        self.assertFalse(self.switch.first.held)

    def test_batch_and_restore(self):
        changes = {
            7: {"pvid": 20, "@3": "tagged", "egress_rate_limit_kbps": 2048},
            8: {"autoneg": "disabled", "speed": 10, "duplex": "disabled"},
            10: {"status": "disabled"},
        }
        self.assertTrue(self.switch.apply(message(changes)))
        got = self.switch.read_config()
        self.assertEqual((got.ports[7].native, got.ports[7].tagged), (20, {30}))
        self.assertEqual(self.device.raw["limits"][6], [512, 2048])
        self.assertEqual(got.ports[8].speed, (10, False))
        self.assertFalse(got.ports[10].enabled)
        self.assertEqual(self.device.events[0], "/Config.cfg")
        self.assertEqual(self.device.events.count("/savingconfig.cgi"), 1)
        self.assertEqual(next(self.switch.root.glob("*.cfg")).stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.switch.apply(message()))
        self.assertEqual(self.device.raw, self.original)

    def test_new_vlan(self):
        for opts in ({"pvid": 40}, {"@1": "exclude"}):
            with self.assertLogs("dragoman", level="INFO") as logs:
                self.assertFalse(
                    self.switch.apply(message({7: opts, 8: {"status": "disabled"}}, [*NETS, (40, "tagged")]))
                )
            self.assertIn("invalid native", " ".join(logs.output))
        self.assertFalse(self.device.events)
        self.assertTrue(
            self.switch.apply(
                message({7: {"@4": "tagged"}, 8: {"status": "disabled"}}, [*NETS, (40, "tagged")])
            )
        )
        self.assertFalse(self.switch.read_config().ports[8].enabled)
        self.assertFalse(self.switch.live.ports[7].tagged)

    def test_switch_only(self):
        for members in ([3], [], [8]):
            self.device.raw["tag"]["30"] = members[:]
            self.device.raw["ports"][6][0] = 1
            self.assertTrue(self.switch.apply(message({7: {"status": "disabled"}}, NETS[:2])))
            self.assertEqual(self.device.raw["tag"]["30"], members)
            self.assertEqual(self.device.raw["ports"][6][0], 0)
        self.device.raw["pvid"][9] = 30
        self.device.raw["plain"]["30"] = [10]
        self.assertTrue(self.switch.apply(message(nets=NETS[:2])))
        self.assertEqual(self.device.raw["pvid"][9], 30)

    def test_uplink_tags(self):
        self.device.raw["tag"]["30"] = []
        self.switch.protect = {3, 9}
        self.assertTrue(self.switch.apply(message({7: {"status": "disabled"}})))
        self.assertEqual(self.device.raw["tag"]["30"], [])
        self.switch.protect = {9}
        self.assertTrue(self.switch.apply(message()))
        self.assertEqual(self.device.raw, self.original)
        self.assertFalse(self.switch.apply(message({3: {"pvid": 20}})))
        self.assertFalse(self.switch.apply(message({3: {"@3": "exclude"}})))
        self.assertTrue(self.switch.apply(message({3: {"@3": "exclude"}, 7: {"@3": "tagged"}})))
        self.assertEqual(self.device.raw["tag"]["30"], [7])
        self.assertEqual(self.device.raw["ports"], self.original["ports"])

    def test_odd_and_names(self):
        self.device.raw["names"]["20"] = "Lab Test"
        self.device.raw["plain"]["20"] = [6]
        self.device.raw["plain"]["30"] = [6]
        self.assertTrue(self.switch.read_config().ports[6].odd)
        with self.assertLogs("dragoman", level="INFO") as logs:
            self.assertTrue(self.switch.apply(message({7: {"pvid": 20}})))
        self.assertIn("port 7: VLAN 1 stays", " ".join(logs.output))
        self.assertEqual(self.device.raw["plain"]["20"], [6, 7])
        self.assertEqual(self.device.raw["plain"]["30"], [6])
        self.assertEqual(self.device.raw["names"]["20"], "Lab Test")
        self.assertFalse(self.switch.apply(message({6: {"pvid": 30}})))

    def test_rate_and_flow(self):
        self.device.raw["ports"][6][2] = 1
        change = message(
            {7: {"autoneg": "disabled", "speed": 10, "duplex": "disabled", "egress_rate_limit_kbps": 1500}}
        )
        self.assertTrue(self.switch.apply(change))
        self.assertEqual(self.device.raw["limits"][6], [512, 1472])
        self.assertEqual(self.device.raw["ports"][6][:3], [1, 2, 1])
        self.device.events.clear()
        self.assertTrue(self.switch.apply(change))
        self.assertFalse(self.switch.apply(message({7: {"egress_rate_limit_kbps": 1}})))
        self.assertFalse(self.device.events)

    def test_retention(self):
        keep = self.switch.root / "manual.cfg"
        keep.touch()
        for i in range(8):
            self.assertTrue(self.switch.apply(message({7: {"pvid": 20 if i % 2 == 0 else 1}})))
        self.assertTrue(keep.exists())
        self.assertEqual(len(list(self.switch.root.glob("*.cfg"))), 6)

    def test_timeout_after_write(self):
        for failure in ("/port_setting.cgi", "/savingconfig.cgi", "/vlan_8021q_based_set.cgi"):
            with self.subTest(failure=failure):
                self.check_timeout(failure)

    def check_timeout(self, failure):
        failed = []

        def change(url, fields=None):
            result = original(url, fields)
            if url.partition("?")[0] == failure and not failed:
                failed.append(1)
                raise TimeoutError()
            return result

        def snapshot(get):
            if failed == [1]:
                failed.append(2)
                raise TimeoutError()
            return self.device.snapshot(get)

        original = self.device.change
        with (
            patch.object(w, "snapshot", snapshot),
            patch.object(self.device, "change", change),
            patch.object(self.device, "visit", wraps=self.device.visit) as login,
            patch.object(w.time, "sleep"),
        ):
            self.assertFalse(self.switch.apply(message({7: {"pvid": 20}, 8: {"status": "disabled"}})))
            self.assertGreaterEqual(login.call_count, 4)
        self.assertEqual(failed, [1, 2])
        self.assertEqual(self.device.raw, self.original)
        self.assertFalse(self.switch.unsettled())
        self.assertEqual(
            self.device.events.count("/savingconfig.cgi"), 2 if failure == "/savingconfig.cgi" else 0
        )
        self.device.events.clear()
        self.assertTrue(self.switch.apply(message()))

    def test_dry_run(self):
        self.switch.apply_enabled = False
        with self.assertLogs("dragoman", level="INFO") as logs:
            self.assertTrue(self.switch.apply(message({3: {"status": "disabled"}})))
        self.assertIn("TPLINK_UPLINK", " ".join(logs.output))
        self.assertFalse(self.device.events)

    def test_protection(self):
        for i in (3, 9):
            self.assertFalse(self.switch.apply(message({i: {"status": "disabled"}, 8: {"pvid": 20}})))
        self.device.rows[2]["up"] = False
        self.assertFalse(self.switch.apply(message({8: {"pvid": 20}})))
        self.assertFalse(self.device.events)

    def test_mirror(self):
        def mirror(src):
            return {"opmode": "mirror", "mirror_port": src}

        self.assertFalse(self.switch.apply(message({7: mirror(3)})))
        self.assertFalse(self.switch.apply(message({8: mirror(4)})))
        self.assertTrue(self.switch.apply(message({7: mirror(4)})))
        self.assertEqual(self.switch.read_config().ports[7].mirror, 4)
        self.assertTrue(self.switch.apply(message()))
        self.assertEqual(self.device.raw, self.original)

    def test_first_push_after_forget(self):
        self.switch.forgotten()
        self.switch.adopted()
        self.switch.apply(message({7: {"pvid": 30}}))
        self.assertTrue(self.switch.first.held)
        self.assertFalse(self.device.events)
        self.assertTrue(self.switch.apply(message()))
        self.assertTrue(self.switch.apply(message({7: {"pvid": 30}})))
        self.assertEqual(self.device.raw["pvid"][6], 30)

    def test_drift(self):
        self.device.raw["ports"][6][0] = 0
        self.assertTrue(self.switch._reconcile(drift=True))
        self.assertEqual(self.device.raw, self.original)

    def test_incomplete(self):
        self.assertFalse(self.switch.apply(cfg({3: {"opmode": "switch"}})))
        self.assertFalse(self.device.events)

    def test_rollback(self):
        for failure in ("/vlan_port_pvid_set.cgi", "/port_setting.cgi", "/savingconfig.cgi"):
            self.device.fail = failure
            self.assertFalse(self.switch.apply(message({7: {"pvid": 20}, 8: {"status": "disabled"}})))
            self.assertEqual(self.device.raw, self.original)
            self.assertFalse(self.switch.unsettled())

    def test_unconfirmed_rollback(self):
        def timeout(*args):
            self.device.events.append("timeout")
            raise TimeoutError()

        def unavailable(get):
            if len(self.device.events) > 1:
                raise TimeoutError()
            return self.device.snapshot(get)

        with (
            patch.object(w, "snapshot", unavailable),
            patch.object(w.time, "monotonic", side_effect=[0, 21]),
            patch.object(w, "send", side_effect=timeout),
            self.assertLogs(w.log) as logs,
        ):
            self.assertIsNone(self.switch.apply(message({7: {"pvid": 20}})))
        self.assertIn("Power cycling", " ".join(logs.output))
        self.assertTrue(self.switch.unsettled())
        self.assertIsNone(self.switch.apply(message({7: {"pvid": 20}})))
        self.assertEqual(self.device.events, ["/Config.cfg", "timeout"])

    def test_bad_backup(self):
        self.device.backup = "<html>"
        self.assertFalse(self.switch.apply(message({7: {"pvid": 20}})))
        self.assertEqual(self.device.events, ["/Config.cfg"])

    def test_drift_during_rollback(self):
        changed = deepcopy(self.original)
        changed["tag"]["20"].clear()
        with self.assertRaises(ValueError):
            w.guard(changed, self.original, {7, 8})

    def test_driver_roundtrip(self):
        raw = deepcopy(self.original)
        raw["ports"][5][1] = 4
        raw["limits"][7] = [256, 1024]
        raw["mirror"] = {"dest": 7, "rx": [4], "tx": [4]}
        live = w.config(raw)
        self.assertEqual(live.ports[6].speed, (100, False))
        self.assertEqual(live.ports[8].egress, 1024)
        self.assertEqual(live.ports[7].mirror, 4)
        self.assertEqual(w.target(raw, live), raw)

    def test_unmanaged_fields(self):
        changed = deepcopy(self.original)
        changed["limits"][6][0] = 42
        with self.assertRaises(ValueError):
            w.guard(changed, self.original, {7})

    def test_config_parser(self):
        data = self.device.data.copy()
        key = "Vlan8021QRpm.htm"
        data[key] = data[key].replace("[0,4,4]", "[0,4,8]")
        with self.assertRaisesRegex(ValueError, "masks disagree"):
            self.vlan_reader(data.__getitem__)

    def test_unsupported_speed(self):
        self.assertFalse(self.switch.apply(message({8: {"autoneg": "disabled", "speed": 2500}})))
        self.assertFalse(self.device.events)
