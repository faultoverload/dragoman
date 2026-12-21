import unittest

from tests.util import fixture
import cisco

PORTS_24 = cisco.expand_ports("Gi1/0/1-24,Te1/1/3-4")


class TranslatorTest(unittest.TestCase):
    def test_udm_config_server_port_is_trunk_with_native_20(self):
        desired, _ = cisco.render(cisco.parse_cfg(fixture("system_cfg_us24pro2_udm.txt")), PORTS_24)
        lines = desired["GigabitEthernet1/0/11"]
        self.assertIn("switchport mode trunk", lines)
        self.assertIn("switchport trunk native vlan 20", lines)
        self.assertIn("description Server", lines)

    def test_second_run_sends_nothing(self):
        desired, _ = cisco.render(cisco.parse_cfg(fixture("system_cfg_us24pro2_udm.txt")), PORTS_24)
        self.assertEqual(cisco.commands(desired, desired), [])

    def test_management_port_never_mapped(self):
        self.assertNotIn("GigabitEthernet0/0", PORTS_24)


if __name__ == "__main__":
    unittest.main()
