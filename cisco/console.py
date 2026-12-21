#!/usr/bin/env python3
"""Send IOS commands to a Catalyst over its console cable (docs/cisco.md).

Runs on the machine the console cable plugs into (a USB serial device, 9600 8N1):
    (echo "$user"; echo "$password"; cat commands.txt) | sudo python3 -I console.py /dev/ttyUSB0

Lines starting with "!" are skipped. Each command waits for a prompt (">" or "#") before the next. It answers
the setup dialog ("no"), "Press RETURN", [confirm] and the console login after "aaa new-model" (user and
password from the first two lines of stdin, never echoed). Output is printed with any line holding
"secret" or "password" cut short. No pyserial: termios only.
"""

import os
import re
import select
import sys
import termios
import time
import tty

PROMPT = re.compile(rb"[\r\n][\w.\-()/]+[>#] ?$")


def open_port(path):
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
    attrs = termios.tcgetattr(fd)
    tty.setraw(fd)
    attrs = termios.tcgetattr(fd)
    attrs[4] = attrs[5] = termios.B9600
    attrs[2] = (attrs[2] & ~termios.CSIZE & ~termios.PARENB & ~termios.CSTOPB) | termios.CS8 | termios.CLOCAL | termios.CREAD
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def show(chunk):
    for line in chunk.decode("utf-8", "replace").splitlines():
        if re.search(r"secret|password", line, re.I):
            line = line[: line.lower().find("secret") if "secret" in line.lower() else line.lower().find("password")] + "<hidden>"
        sys.stdout.write(line + "\n")
    sys.stdout.flush()


def read_until_prompt(fd, timeout=60):
    buf, t0 = b"", time.time()
    while time.time() - t0 < timeout:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            buf += os.read(fd, 4096)
            tail = buf[-200:]
            if b"initial configuration dialog?" in tail:
                os.write(fd, b"no\r")
            elif b"terminate autoinstall?" in tail:
                os.write(fd, b"yes\r")
            elif b"Press RETURN to get started" in tail:
                os.write(fd, b"\r")
            elif tail.rstrip().endswith(b"Username:"):
                os.write(fd, USER.encode() + b"\r")
            elif tail.rstrip().endswith(b"Password:"):
                os.write(fd, PASSWORD.encode() + b"\r")
            elif tail.rstrip().endswith(b"[confirm]"):
                os.write(fd, b"\r")
            elif PROMPT.search(buf[-120:]):
                return buf
    return buf


USER = PASSWORD = ""


def main():
    global USER, PASSWORD
    USER = sys.stdin.readline().rstrip("\n")
    PASSWORD = sys.stdin.readline().rstrip("\n")
    fd = open_port(sys.argv[1])
    os.write(fd, b"\r")
    show(read_until_prompt(fd, 90))
    for raw in sys.stdin:
        line = raw.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("!"):
            continue
        os.write(fd, line.encode() + b"\r")
        out = read_until_prompt(fd, 120 if line.startswith("crypto key") else 60)
        show(out)
    os.close(fd)


if __name__ == "__main__":
    main()
