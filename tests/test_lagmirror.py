import unittest

from tests.util import fixture
import cisco
import cisco_lagmirror as lm

PORTS_24 = cisco.expand_ports("Gi1/0/1-24,Te1/1/3-4")
BASE = fixture("system_cfg_us24pro2_udm.txt")
LAG = "\n".join(f"switch.port.{i}.opmode=aggregate\nswitch.port.{i}.lag=1" for i in (11, 12))   # 11 is the Server trunk
MIRROR = "switch.port.5.opmode=mirror\nswitch.port.5.mirror_port=6"


def render(extra=""):
    return cisco.render(cisco.parse_cfg(BASE + "\n" + extra + "\n"), PORTS_24)


class RenderTest(unittest.TestCase):
    def test_channel_carries_the_masters_vlan_setup(self):
        desired, notes = render(LAG)
        po = desired["Port-channel1"]
        self.assertIn("switchport mode trunk", po)
        self.assertIn("switchport trunk native vlan 20", po)
        self.assertFalse([n for n in notes if "opmode" in n])

    def test_every_member_gets_the_channel_group_after_the_same_vlan_lines(self):
        desired, _ = render(LAG)
        for port in ("GigabitEthernet1/0/11", "GigabitEthernet1/0/12"):
            lines = desired[port]
            self.assertEqual(lines[-1], "channel-group 1 mode active")
            self.assertTrue(set(desired["Port-channel1"]) <= set(lines))

    def test_without_aggregation_nothing_changes(self):
        desired, _ = render()
        self.assertFalse([b for b in desired if lm.is_channel(b)])
        self.assertEqual(desired["monitor"], [])
        self.assertFalse([l for l in desired["GigabitEthernet1/0/11"] if "channel" in l])

    def test_mirror_becomes_a_span_session_numbered_by_destination(self):
        desired, notes = render(MIRROR)
        self.assertEqual(desired["monitor"], [
            "monitor session 5 source interface GigabitEthernet1/0/6 both",
            "monitor session 5 destination interface GigabitEthernet1/0/5"])
        self.assertFalse([n for n in notes if "opmode" in n])

    def test_impossible_mirrors_are_noted_not_sent(self):
        for bad in ("switch.port.5.mirror_port=5", "switch.port.5.mirror_port=99", "switch.port.5.mirror_port="):
            desired, notes = render("switch.port.5.opmode=mirror\n" + bad)
            self.assertEqual(desired["monitor"], [])
            self.assertTrue([n for n in notes if "mirror" in n])

    def test_lag_id_out_of_range_is_noted(self):
        desired, notes = render(LAG.replace("lag=1", "lag=200"))
        self.assertNotIn("Port-channel200", desired)
        self.assertTrue([n for n in notes if "lag 200" in n])


class CommandsTest(unittest.TestCase):
    def test_new_lag_builds_the_channel_before_the_members_join(self):
        desired, _ = render(LAG)
        applied, _ = render()
        cmds = cisco.commands(desired, applied)
        self.assertLess(cmds.index("interface Port-channel1"), cmds.index("interface GigabitEthernet1/0/11"))
        self.assertIn(" channel-group 1 mode active", cmds)

    def test_second_run_sends_nothing(self):
        desired, _ = render(LAG + "\n" + MIRROR)
        self.assertEqual(cisco.commands(desired, desired), [])

    def test_removed_lag_releases_members_then_deletes_the_channel(self):
        applied, _ = render(LAG)
        desired, _ = render("switch.port.11.opmode=switch\nswitch.port.12.opmode=switch")
        cmds = cisco.commands(desired, applied)
        self.assertEqual(cmds.count(" no channel-group"), 2)
        self.assertEqual(cmds[-1], "no interface Port-channel1")
        self.assertLess(max(i for i, c in enumerate(cmds) if c == " no channel-group"), len(cmds) - 1)
        self.assertNotIn(" channel-group 1 mode active", cmds)

    def test_one_member_leaving_keeps_the_channel(self):
        applied, _ = render(LAG)
        desired, _ = render(LAG + "\nswitch.port.12.opmode=switch")
        cmds = cisco.commands(desired, applied)
        self.assertEqual(cmds.count(" no channel-group"), 1)
        self.assertNotIn("no interface Port-channel1", cmds)

    def test_member_moving_to_another_lag_leaves_the_first(self):
        applied, _ = render(LAG)
        desired, _ = render(LAG.replace("lag=1", "lag=2"))
        cmds = cisco.commands(desired, applied)
        self.assertLess(cmds.index(" no channel-group"), cmds.index(" channel-group 2 mode active"))
        self.assertIn("no interface Port-channel1", cmds)

    def test_changed_mirror_source_rebuilds_the_session(self):
        applied, _ = render(MIRROR)
        desired, _ = render(MIRROR.replace("=6", "=7"))
        self.assertEqual(cisco.commands(desired, applied), [
            "no monitor session 5",
            "monitor session 5 source interface GigabitEthernet1/0/7 both",
            "monitor session 5 destination interface GigabitEthernet1/0/5"])

    def test_removed_mirror_removes_the_session(self):
        applied, _ = render(MIRROR)
        desired, _ = render("switch.port.5.opmode=switch")
        self.assertEqual(cisco.commands(desired, applied), ["no monitor session 5"])

    def test_record_from_before_this_feature_has_no_monitor_key(self):
        desired, _ = render()
        old = {k: v for k, v in desired.items() if k != "monitor"}
        self.assertEqual(cisco.commands(desired, old), [])


class ReportTest(unittest.TestCase):
    def rows(self):
        return [{"port_idx": i} for i in range(1, 25)]

    def test_aggregation_read_back_from_the_applied_record(self):
        desired, _ = render(LAG)
        self.assertEqual(lm.members_from_record(desired, PORTS_24), {1: [11, 12]})

    def test_master_and_members_are_marked(self):
        rows = lm.annotate(self.rows(), {1: [11, 12]})
        by = {r["port_idx"]: r for r in rows}
        self.assertEqual((by[11]["aggregate_num_ports"], by[11]["lag_idx"]), (2, 1))
        self.assertEqual((by[12]["aggregated_by"], by[12]["lag_idx"]), (11, 1))
        self.assertNotIn("lag_idx", by[10])

    def test_simulated_switch_reads_the_lag_from_the_raw_config(self):
        ports = lm.ports_from_text(BASE + "\n" + LAG)
        self.assertEqual(lm.lags(ports), {1: [11, 12]})


if __name__ == "__main__":
    unittest.main()
