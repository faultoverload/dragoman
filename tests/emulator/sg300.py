"""An SG300 that answers as Cisco's 300 series does, so the backend can be tested with no switch (docs/testing.md).

The emulator is a small SSH server whose answers come from the recorded files in tests/fixtures/sg300/. Those
files are the real output of a Cisco SG300-10PP on firmware 1.4.11.4, taken on 2026-12-24 and redacted
(tools/sg300-captures.py masks the client MAC addresses). It behaves like the switch in the ways that matter
to a reading backend:

  * it asks for the user name and the password inside the session (the SSH login itself is "none"), and only
    then gives a "#" prompt
  * it prints the recorded transcript of a `show` command byte for byte, and refuses the commands it does not
    know with the switch's own "% Invalid input detected at '^' marker."
  * it prints syslog lines into the session at any moment, the way the real switch does
  * `typed` keeps every command the backend sent, in order, so a test can say what a read sent

It takes no configuring command: anything that is not a `show` is refused, as a command the switch does not know.

It is used by tests/test_sg300.py; the same file can be run by hand:

    python3 -m tests.emulator.sg300          # starts a server and prints its port
"""

import asyncio
import os
import re
import threading

import asyncssh

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "fixtures", "sg300")


# The answers of the switch, by the command that asks for them. Every read command the backend sends is here.
ANSWERS = {
    "show interfaces status": "interfaces-status.txt",
    "show interfaces counters": "interfaces-counters.txt",
    "show interfaces counters gigabitethernet 2": "interfaces-counters-gi2.txt",
    "show vlan": "vlan.txt",
    "show power inline": "power-inline.txt",
    "show mac address-table": "mac-address-table.txt",
    "show lldp neighbors": "lldp-neighbors.txt",
    "show system": "system.txt",
    "show version": "version.txt",
    "show cpu utilization": "cpu-utilization.txt",
    "show ip interface": "ip-interface.txt",
    "show snmp": "snmp.txt",
    "show running-config": "running-config.txt",
    "terminal datadump": None,
}

# The commands the firmware refuses, with the answer the real switch gives. These are the measured gaps:
# `show lldp neighbors detail` takes no parameters on this firmware and `show memory statistics` does not
# exist at all.
REFUSED = {
    "show lldp neighbors detail": "% Wrong number of parameters or invalid range, size or characters entered",
    "show memory statistics": "% Unrecognized command",
}

# The refusal of a command the switch does not know. The emulator answers it the way the firmware does.
INVALID = "% Invalid input detected at '^' marker."

# The prompt of the switch: its host name and the sign of the level.
PROMPT = "switch000007"

# The syslog lines the real switch prints into the session, taken from the capture of `show logging`: the
# switch prints them behind the prompt at any moment, without redrawing the prompt.
SYSLOG = [
    "24-Dec-2026 10:48:44 :%AAA-I-CONNECT: User CLI session for user dragoman over ssh , "
    "source 192.0.2.6 destination  192.0.2.10 ACCEPTED",
    "24-Dec-2026 08:11:18 :%SECURITYSUITE-I-SECSYNBLOCKED: 08:11:18 24-Dec-2026:",
]


def fixture(name):
    """The recorded transcript of a command, without the `$ command` line the capture starts with."""
    with open(os.path.join(FIXTURES, name)) as fh:
        text = fh.read()
    if text.startswith("$ "):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    return text


def _port_counters(table, number):
    """One port's rows of the recorded table of all the ports, as the switch's own per-port answer.

    The table of `show interfaces counters` has four blocks: the ports' in and out counters, then the PoE
    channels' in and out counters. The wanted port's row is taken out of the first two blocks, and the
    heading of each of them is kept, so the answer has the shape the switch's own per-port answer has
    (see the capture of `show interfaces counters gigabitethernet 2`). The PoE channels' tables are left
    out: they are the switch's own internal power ports.
    """
    wanted = f"gi{number}"
    out = []
    for direction in ("In", "Out"):
        head = re.search(rf"^\s*Port\s+{direction}UcastPkts.*$", table, re.M)
        if not head:
            continue
        lines = table[head.end():].split("\n")
        out.append(head.group(0))
        # The dashed rule under the heading: the switch prints it, and the parser steps over it. It is the
        # line that follows the heading in the recorded table.
        rule = next((line for line in lines if line.strip()), "")
        if re.fullmatch(r"[\s-]+", rule):
            out.append(rule)
        for index, line in enumerate(lines):
            if re.match(r"^\s*Ch\s+(In|Out)UcastPkts", line):     # the PoE channels' tables
                break
            if not re.match(rf"^\s*{wanted}\s", line):
                continue
            out.append(line)
            # The octets may be wrapped onto the next line: that line holds the rest of the number.
            if index + 1 < len(lines) and re.fullmatch(r"\s+\d+\s*", lines[index + 1]):
                out.append(lines[index + 1])
            break
    # The switch ends its answer with a newline, so the prompt that follows is on a line of its own.
    return "\n".join(out) + "\n"


class Sg300:
    """The emulator."""

    def __init__(self, privileged=True, enable=None, algorithms=None, syslog=False,
                 user="reader", password="***", garble=None, refuse=(), silent=()):
        self.privileged, self.enable = privileged, enable
        self.algorithms = algorithms or {}
        self.syslog = syslog            # whether the switch prints syslog lines into the session
        self.user, self.password = user, password
        # The commands whose answer is broken: {command: the text the switch sends instead}. A garbled answer
        # is how a switch that is busy, or a link that breaks mid-output, looks to the agent.
        self.garble = garble or {}
        # The commands the switch refuses with its own "%" answer, whatever the switch would otherwise do:
        # {command: the refusal}. This is how a firmware without a command behaves.
        self.refuse = dict(refuse or {})
        # The commands the switch takes and never answers: the agent waits for a prompt that does not come.
        # This is how a switch that has stopped answering looks to the agent, and the agent has to give up
        # rather than wait forever.
        self.silent = set(silent or ())
        self.typed = []                 # every command the backend sent, in order
        self.sessions = 0               # how many times it logged in
        self.loop, ready = asyncio.new_event_loop(), threading.Event()

        async def serve():
            switch = self

            class Server(asyncssh.SSHServer):
                def begin_auth(self, username):
                    # The real switch takes the SSH login as "none" and asks for the user name and the
                    # password inside the session, so the SSH layer takes anything: False means no
                    # authentication is required and the session opens straight away.
                    return False

                def password_auth_supported(self):
                    return False

                def validate_password(self, username, password):
                    return False

            self.server = await asyncssh.create_server(
                Server, "127.0.0.1", 0, server_host_keys=[asyncssh.generate_private_key("ssh-rsa", key_size=2048)],
                process_factory=switch._shell, line_editor=False, **self.algorithms)
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()

        self.loop.create_task(serve())
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        ready.wait(10)

    async def _shell(self, p):
        # The prompt of the session, the way the 300 series writes it: the host name, then the sign of the
        # level. In the configuration modes the name of the mode stands between the host name and the "#":
        # "switchxxxxxx(config)#", "switchxxxxxx(config-if)#", "switchxxxxxx(config-vlan)#" (Cisco's "300
        # Series Managed Switches Command Line Interface Guide", release 1.4). The "#" is there in every
        # mode: the sign says that the session is privileged, not that it is in the configuration mode.
        sign = "#" if self.privileged else ">"
        self.sessions += 1
        # The switch asks for the user name and the password inside the session: the SSH login itself is
        # "none" and gives nothing.
        p.stdout.write("User Name:")
        line, asking = "", "user"
        try:
            while (ch := await p.stdin.read(1)):
                if ch != "\n":
                    line += ch
                    continue
                cmd, line = line, ""
                if asking is not None:
                    if asking == "user":
                        if cmd == self.user:
                            asking = "password"
                            p.stdout.write("Password:")
                        else:
                            p.stdout.write("\r\nError - incorrect username or password.\r\n")
                            p.stdout.write("User Name:")
                        continue
                    asking = None
                    if cmd == self.password:
                        sign = "#"
                    else:
                        p.stdout.write("\r\nError - incorrect username or password.\r\n")
                    p.stdout.write(f"{PROMPT}{sign}")
                    continue
                self.typed.append(cmd)
                p.stdout.write(cmd + "\r\n")
                # The switch takes the command and says nothing: the agent waits for a prompt that does not
                # come, and has to give up rather than wait forever.
                if cmd in self.silent:
                    continue
                # A command this firmware does not have: its own refusal, whatever it would otherwise do.
                if cmd in self.refuse:
                    p.stdout.write(f"{self.refuse[cmd]}\r\n{PROMPT}{sign}")
                    continue
                if cmd == "login":
                    asking = "user"
                    p.stdout.write("User Name:")
                    continue
                if cmd.startswith("show "):
                    p.stdout.write(self._show(cmd))
                    p.stdout.write(f"{PROMPT}{sign}")
                    if self.syslog:
                        # The real switch prints syslog lines into the session, behind the prompt.
                        for line_of_log in SYSLOG:
                            p.stdout.write("\r\n" + line_of_log + "\r\n")
                        p.stdout.write(f"{PROMPT}{sign}")
                    continue
                # A command the switch does not know: its own refusal.
                p.stdout.write(f"{INVALID}\r\n{PROMPT}{sign}")
        except (asyncssh.Error, OSError):
            pass
        p.exit(0)

    def _show(self, cmd):
        """The switch's answer to a show command: the recorded transcript, byte for byte."""
        if cmd in self.garble:
            # A broken answer: what the switch sends when it is busy or the link breaks mid-output. The
            # answer ends with a newline, the way every other answer does, so the prompt that follows it
            # stands on a line of its own.
            text = self.garble[cmd].replace("\n", "\r\n")
            return text if text.endswith("\r\n") else text + "\r\n"
        if cmd in REFUSED:
            return f"{REFUSED[cmd]}\r\n"
        if cmd == "show running-config":
            return fixture("running-config.txt").replace("\n", "\r\n")
        name = ANSWERS.get(cmd)
        if name is None:
            for key, value in ANSWERS.items():
                if key.startswith(cmd) and value:
                    name = value
                    break
        if name is None:
            # The per-port form of the counters: `show interfaces counters gigabitethernet N`.
            per_port = re.fullmatch(r"show interfaces counters gigabitethernet (\d+)", cmd)
            if per_port:
                return self._counters_of_port(int(per_port[1]))
            return "% Invalid input detected at '^' marker.\r\n"
        return fixture(name).replace("\n", "\r\n")

    def _counters_of_port(self, number):
        """The answer of `show interfaces counters gigabitethernet N`.

        The capture of that command holds one port only (gi2), and it is played back byte for byte. For the
        other ports the emulator builds the answer from the recorded table of all the ports: that table has
        the traffic counters of every port, but not the error counters, so the answer of a port that was
        not captured has no error counters in it. Nothing is made up.
        """
        recorded = ANSWERS.get(f"show interfaces counters gigabitethernet {number}")
        if recorded:
            return fixture(recorded).replace("\n", "\r\n")
        return _port_counters(fixture("interfaces-counters.txt"), number).replace("\n", "\r\n")

    def close(self):
        self.loop.call_soon_threadsafe(self.server.close)


def main():   # started by hand: prints the port and waits
    switch = Sg300()
    print(f"the emulator is on 127.0.0.1:{switch.port} (reader/secret)")
    try:
        switch.loop.run_forever()
    except KeyboardInterrupt:
        switch.close()


if __name__ == "__main__":
    main()
