"""A recorded-transcript EdgeRouter: the EdgeOS backend's SSH session, answered from the fixtures.

The fake holds the captured `show` output of an EdgeRouter Lite 3-Port on EdgeOS v3.0.1 (2026-12-24,
redacted; the client MAC addresses masked by tools/build-edgeos-fixtures.py) and replays it byte for byte.
It stands in for the `Cli` object of agent/edgeos.py, so the parsers and the inform payload are tested
against this device's real output without the device.

Two things are checked here, not only in the tests: every command the backend asks for is one the
allow-list permits, and the fake refuses anything else the way the real Cli does.
"""

import os

import tests.util  # noqa: F401  (puts agent/ on the path, so `import edgeos` works)

import edgeos

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "edgeos")

# The command in the fixtures and the file that holds its recorded output.
TRANSCRIPTS = {
    "show version": "show-version.txt",
    "show system uptime": "show-system-uptime.txt",
    "show system memory": "show-system-memory.txt",
    "show hardware cpu": "show-hardware-cpu.txt",
    "show interfaces": "show-interfaces.txt",
    "show interfaces detail": "show-interfaces-detail.txt",
    "show interfaces ethernet eth0 physical": "show-interfaces-ethernet-eth0-physical.txt",
    "show interfaces ethernet eth1 physical": "show-interfaces-ethernet-eth1-physical.txt",
    "show interfaces ethernet eth2 physical": "show-interfaces-ethernet-eth2-physical.txt",
    "show arp": "show-arp.txt",
    "show dhcp leases": "show-dhcp-leases.txt",
    "show dhcp statistics": "show-dhcp-statistics.txt",
    "show ip route": "show-ip-route.txt",
    "show ubnt offload": "show-ubnt-offload.txt",
    "show configuration": "show-configuration.txt",
}
# The files in /proc and /sys, as they were read.
FILES = {
    "/proc/net/dev": "proc-net-dev.txt",
    "/proc/meminfo": "proc-meminfo.txt",
    "/proc/loadavg": "loadavg.txt",
    "/proc/cpuinfo": "proc-cpuinfo.txt",
    "/sys/class/thermal/thermal_zone0/temp": "thermal.txt",
}


class Recorded:
    """The router's recorded answers. Every command is answered from the fixture, byte for byte."""

    def __init__(self, directory=HERE):
        self.directory = directory
        self.asked = []          # every command and file the backend asked for, in order
        self.transcripts = {}
        for command, name in TRANSCRIPTS.items():
            self.transcripts[command] = self._read(name)
        self.files = {}
        for path, name in FILES.items():
            self.files[path] = self._read(name)

    def _read(self, name):
        with open(os.path.join(self.directory, name)) as fh:
            return fh.read()

    async def run(self, command):
        """The recorded output of one command.

        The fake refuses anything the allow-list does not hold, the way the real Cli does
        (agent/edgeos.py): a command that would change the router never gets an answer here
        either, so a backend that tried to send one fails in the test rather than on the device.
        """
        self.asked.append(command)
        edgeos.check_command(command)
        if command not in self.transcripts:
            raise KeyError(f"no recorded answer for {command!r}")
        return self.transcripts[command]

    async def read_file(self, path):
        """The recorded content of one file in /proc or /sys. Only the files on the allow-list."""
        self.asked.append(path)
        edgeos.check_file(path)
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]
