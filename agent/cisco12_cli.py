"""One CLI session to a Catalyst on classic IOS 12.2 (docs/cisco12.md, "Sessions").

The session is the same shape as the Catalyst backend's (agent/cisco_session.py), written for 12.2:
  * `terminal length 0` before anything else, so IOS never pages;
  * the echo of each command is awaited and the prompt after it ends the read, so every line of output belongs
    to the command that printed it;
  * a "?" in a line is refused: typed at a vty it calls up IOS's help and the echo never comes back;
  * in configuration mode the prompt carries the mode in brackets ("SW3750(config)#"), which tells the caller
    whether a sub-mode was entered.

The 3750G of this project speaks only the SSH algorithms of its age. They are added after the current ones
(the pattern of agent/fastiron.py), so a switch with better algorithms does not use them.
"""

import asyncio
import re

# IOS 12.2 on the 3750G offers diffie-hellman-group1-sha1, ssh-rsa and the CBC ciphers. Behind the current
# ones, so a newer release never uses them.
LEGACY = {"kex_algs": "+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
          "encryption_algs": "+aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc",
          "server_host_key_algs": "+ssh-rsa,ssh-dss"}

# hostname, optional mode in brackets, then # or >. Matched only at the end of the buffer, after a line break.
PROMPT_RE = re.compile(r"(?:^|[\r\n])([\w.\-]+)(?:\(([\w\-/]+)\))?([#>])[ \t]*$")
CTRL_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x07\x0b\x0c\x0e-\x1f]")   # keeps \b and \r: render()

# IOS 12.2 keeps the first 252 typed characters of a line and drops the rest without a word. Stay well below.
MAX_LINE = 240


class SessionError(Exception):
    """The session broke off: the switch did not answer, or said something the caller cannot read."""

    def __init__(self, msg, tail=""):
        super().__init__(msg)
        self.tail = tail   # the end of what the switch sent, for debugging; may hold config text, so not logged


class Result:
    """One command's answer."""

    def __init__(self, cmd, output, mode):
        self.cmd, self.output, self.mode = cmd, output, mode   # mode: None (exec) or "config", "config-if", ...

    def errors(self):
        """The lines that mean IOS refused the command."""
        return [l.strip() for l in self.output.splitlines() if l.strip().startswith("%")]

    def __repr__(self):
        return f"Result({self.cmd!r}, mode={self.mode!r}, {len(self.output)} chars)"


def render(text):
    """Text as a terminal would show it. IOS edits a line wider than the terminal in place (backspaces,
    rewrites), so the echo of a long command is only readable after this.

    A carriage return moves the cursor to the start of the line and nothing is written after it, so the line
    keeps the characters it had ("abc\\r" shows "abc"). A newline ends the line: it does not open a new empty
    one, so a text that ends with a newline does not gain a trailing blank line.
    """
    out = []
    for line in text.split("\n"):
        cells, pos = [], 0
        for ch in line:
            if ch == "\b":
                pos = max(0, pos - 1)
            elif ch == "\r":
                pos = 0
            else:
                if pos < len(cells):
                    cells[pos] = ch
                else:
                    cells.append(ch)
                pos += 1
        out.append("".join(cells))
    if out and out[-1] == "" and text.endswith("\n"):
        out.pop()   # the newline ended the last line; it did not start an empty one
    return "\n".join(out)


def clean(text):
    """Output without the control characters and the padding a terminal would drop."""
    return "\n".join(line.rstrip() for line in CTRL_RE.sub("", text.replace("\r\n", "\n")).split("\n"))


class Session:
    """Wraps an asyncssh process (or anything with stdin.write and an async stdout.read)."""

    def __init__(self, proc, timeout=20):
        self.proc, self.timeout = proc, timeout
        self.raw = self.buf = ""   # what arrived since the last prompt, and how a terminal would show it
        self.host = None

    async def _more(self, timeout):
        try:
            chunk = await asyncio.wait_for(self.proc.stdout.read(4096), timeout)
        except asyncio.TimeoutError:
            raise SessionError("no answer from the switch", self.buf[-300:])
        if not chunk:
            raise SessionError("session closed by the switch", self.buf[-300:])
        self.raw += CTRL_RE.sub("", chunk.replace("\r\n", "\n"))
        self.buf = render(self.raw)

    async def start(self):
        """Read the banner up to the first prompt and learn the hostname from it."""
        while True:
            m = PROMPT_RE.search(self.buf)
            if m:
                self.host = m.group(1)
                self.raw = self.buf = ""
                if m.group(3) != "#":
                    raise SessionError("logged in without privilege 15 (prompt ends in >)")
                return
            await self._more(self.timeout)

    async def run(self, cmd, timeout=None):
        """Send one line and return its Result once the prompt after its echo has arrived."""
        timeout = timeout or self.timeout
        if not re.fullmatch(r"[\x20-\x7e]*", cmd) or "?" in cmd:
            # Defence in depth: a control character would end the line early or leave configuration mode, and a
            # "?" calls up IOS's help instead of completing the line. Nothing the agent builds contains either.
            raise SessionError(f"refused to send a line with a control, non-ASCII or '?' character: {cmd[:60]!r}")
        if len(cmd) > MAX_LINE:
            raise SessionError(f"refused to send a line of {len(cmd)} characters; IOS keeps {MAX_LINE}")
        self.proc.stdin.write(cmd + "\n")
        try:
            return await self._result(cmd, timeout)
        except SessionError as exc:
            raise SessionError(f"{exc} after {cmd.strip()[:60]!r}", exc.tail) from None

    async def _result(self, cmd, timeout):
        # IOS echoes what was typed; a line wider than the terminal is scrolled and its start replaced by "$", so
        # wait for the end of the line. An empty line has no echo: wait for the newline.
        tail = cmd.strip()[-16:]
        while True:
            pos = self.buf.find(tail) if tail else self.buf.find("\n")
            if pos >= 0:
                after = self.buf[pos + len(tail):]
                m = PROMPT_RE.search(after)
                if m and "\n" in after and m.group(1) == self.host:
                    self.raw = self.buf = ""
                    return Result(cmd, after[:m.start()].strip("\n"), m.group(2))
            await self._more(timeout)
