"""A quick look at the translator's output, for the eyes: run it and print what it renders.

Not a test: this is the script that shows what the generated command sets look like, so they can be
read and checked by hand against the router's own configuration syntax.

    /workspace/staging/venv/bin/python tools/edgeos-translator-preview.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "agent"))

import edgeos_translate as translate          # noqa: E402

CONFIG = {
    "networks": [
        {"name": "Personal", "vlan": 20, "ip_subnet": "10.0.2.2/25", "interface": "eth1",
         "dhcpd_enabled": True, "dhcpd_start": "10.0.2.10", "dhcpd_stop": "10.0.2.75",
         "dhcpd_gateway": "10.0.2.2", "dhcpd_dns_1": "10.0.1.6", "dhcpd_leasetime": 86400,
         "dhcpd_static_mappings": [{"name": "Printer1", "ip": "10.0.2.38",
                                    "mac": "48:45:e6:18:3d:ce"}]},
    ],
    "dns": {"listen_on": ["eth1.20"]},
    "wan": {"mode": "dhcp"},
    "port_forwards": [{"name": "Plex", "forwarding_port": 32400, "forwarding_ip": "10.0.1.6",
                       "protocol": "tcp_udp"}],
    "routes": [
        {"static-route_network": "10.9.0.0/24", "static-route_nexthop": "10.0.1.2"},
    ],
    "nat": {"masquerade": True, "interface": "eth0"},
    "firewall": [{"name": "allow the LAN", "action": "ALLOW", "protocol": "ALL", "ruleset": "WAN_IN",
                  "source": "10.0.1.0/27"}],
}

ENV = {name: "1" for name in (
    "EDGEOS_FEATURE_NETWORKS", "EDGEOS_FEATURE_DHCP", "EDGEOS_FEATURE_DNS", "EDGEOS_FEATURE_WAN",
    "EDGEOS_FEATURE_PORT_FORWARDS", "EDGEOS_FEATURE_STATIC_ROUTES", "EDGEOS_FEATURE_NAT",
    "EDGEOS_FEATURE_FIREWALL", "EDGEOS_APPLY")}


def main():
    result = translate.translate(CONFIG, ENV)
    print(f"features on: {', '.join(result['features']['enabled'])}")
    print(f"refused: {result['refused']}")
    print()
    for change in result["changes"]:
        print(f"--- {change.kind} {change.number}  ({change.feature})")
        print(f"    path: {change.path}")
        for command in change.commands:
            print(f"    {command}")
    print()
    print(f"{len(result['changes'])} change(s), {len(result['commands'] if 'commands' in result else [])}")


if __name__ == "__main__":
    main()
