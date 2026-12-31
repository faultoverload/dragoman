"""The least-privilege login: what the agent needs, and what the code enforces instead.

EdgeOS has two roles and no more:

  * **admin** can do everything: read the configuration and change it.
  * **operator** can read the operational state (`show version`, `show interfaces`, ...) but **not the
    configuration**: `show configuration` is refused, and so is every write.

The agent needs both halves. The read path needs `show configuration` (the seed and the drift check
read it), and the write path needs the configuration transaction. Neither role gives both, so the
agent logs in as **admin**, and this module says so plainly rather than pretending the agent runs with
less.

**What is enforced in the code instead.** The role is a coarse switch; the fine-grained limits are in
the agent, and they are in the code that sends the command, not only in the caller:

  * **The read allow-list** (agent/edgeos.py, `ALLOWED` and `ALLOWED_FILES`). A command that is not on
    the list is refused before it reaches the router, and the refusal is logged. The list holds reads
    and nothing else.
  * **The write allow-list** (this module, `WRITE_PATHS` and the command sets the translator renders).
    The write path can only change the configuration paths that are listed, and each change is checked
    against the ownership rule (agent/edgeos_own.py) and the lock-out guard (agent/edgeos_guard.py)
    before it is rendered.
  * **The group.** The configuration is changed with `sg vyattacfg`, so the files the transaction
    writes belong to the `vyattacfg` group and not to the agent's own user.
  * **Key authentication only.** The agent never sends a password: the router's `system login` user has
    a public key, and the agent holds the private one. The agent's own key is the router's own user, so
    a change to `system login` could lock the agent out: that path is guarded (agent/edgeos_guard.py).

**The trade-off, in one line.** The agent holds an admin login, because EdgeOS has no role that can
read the configuration and change it, and a half-privileged agent could not do the drift check or the
write path; what it does not hold is the authority to change anything the operator did not ask for,
which the code above enforces.

This is the design, written down. Whether the router's own access rules (the `access-group` blocks the
operator role has) can be narrowed further for this agent's user has **not** been measured: the
captures of 2026-12-24 do not hold the router's `access-group` configuration, so the exact set of
commands an admin user can be limited to is not known. Labelled UNPROVEN-ON-HARDWARE.
"""

import os
import re
import shlex

# The roles EdgeOS has.
ROLES = ("admin", "operator")

# What each role can do, as the agent knows it.
ROLE_CAN = {
    "admin": {
        "show operational state": True,
        "show configuration": True,
        "change the configuration": True,
        "save the configuration": True,
    },
    "operator": {
        "show operational state": True,
        "show configuration": False,
        "change the configuration": False,
        "save the configuration": False,
    },
}

# The role the agent uses, and why.
AGENT_ROLE = "admin"
AGENT_ROLE_REASON = (
    "EdgeOS has only two roles. An operator cannot run `show configuration`, and the agent's read path "
    "needs it (the seed and the drift check read the configuration). An admin can. So the agent logs in "
    "as admin, and what it does not hold is the authority to change anything the operator did not ask "
    "for: the read allow-list, the write allow-list, the ownership rule and the lock-out guard are all "
    "in the agent's code, not in the router's role."
)

# The configuration paths the agent may write. Everything outside this list is refused, whatever the
# translator produced.
#
# The list is the write side's counterpart of the read allow-list in agent/edgeos.py: it says which
# parts of the router's configuration the agent may touch at all. The paths are the ones the seed reads
# (agent/edgeos_seed.py), so the agent writes where it reads.
WRITE_PATHS = (
    # The networks and the VLANs.
    ("interfaces", ("ethernet", None), ("vif", None)),
    # The DHCP scopes and their static mappings.
    ("service", "dhcp-server", ("shared-network-name", None), ("subnet", None)),
    # The DNS forwarding.
    ("service", "dns", "forwarding"),
    # The NAT rules.
    ("service", "nat", ("rule", None)),
    # The port-forwarding rules.
    ("port-forward", ("rule", None)),
    # The static routes.
    ("protocols", "static", ("route", None)),
    ("protocols", "static", ("interface-route", None)),
    # The firewall's rule sets.
    ("firewall", ("name", None), ("rule", None)),
)


def _norm(path):
    """A path as a tuple of steps, with the steps normalised for comparison."""
    out = []
    for step in path or ():
        if isinstance(step, tuple):
            out.append((step[0], step[1]))
        else:
            out.append((str(step), None))
    return tuple(out)


def _keywords(path):
    """A path as a tuple of keywords, with the names of the blocks left out.

    The write allow-list says which *parts* of the configuration the agent may touch, not which blocks
    inside them: `interfaces ethernet eth1 vif 20` and `interfaces ethernet eth2 vif 30` are the same
    part of the configuration. So the names are left out here and the names are checked by the
    ownership rule and the guard instead.
    """
    out = []
    for step in path or ():
        if isinstance(step, tuple):
            out.append(step[0])
        else:
            out.append(str(step))
    return tuple(out)


def writable(path):
    """Whether the agent may write to `path`.

    A path is writable when it is at or under one of the write paths. The names inside a path step do
    not matter here (the ownership rule and the guard look at those): the list says which parts of the
    configuration may be touched at all.
    """
    path = _keywords(path)
    for allowed in WRITE_PATHS:
        allowed = _keywords(allowed)
        if path[:len(allowed)] == allowed:
            return True
    return False


# The characters a word of a command may have outside quotes: the keywords, the numbers and the names the translator
# leaves bare. Everything else (a value, a description) is in single quotes, which is what the shell is not asked to look
# inside. `shlex.quote` writes a single quote inside a value as `"'"`, so that is the one thing allowed inside double quotes.
BARE = re.compile(r"[A-Za-z0-9_.,:/ -]")


def one_command(command):
    """Whether a line is one command for the shell the apply step runs it in, and nothing else.

    The line is put after `cw ` in a shell script as it is, so a `;`, a `|`, a `$(...)`, a backquote or a newline outside
    quotes would be another command run as the router's configuration user. The translator quotes every value, and this
    is the check at the end that says so: every character outside quotes is one of BARE, and double quotes hold nothing
    but the single quote `shlex.quote` puts in them.
    """
    state = None
    for char in command:
        if ord(char) < 32 or ord(char) == 127:
            return False
        if state is None:
            if char in "'\"":
                state = char
            elif not BARE.match(char):
                return False
        elif state == "'":
            if char == "'":
                state = None
        else:                                         # inside double quotes
            if char == '"':
                state = None
            elif char != "'":
                return False
    return state is None


def command_writable(command):
    """Whether a `set` or `delete` command of the apply step is on the write allow-list.

    This reads the command text itself, the line the router would run, and not the path a change says it has: the
    allow-list is enforced on what is sent. A command is writable when, after `set` or `delete`, its words walk one of
    the WRITE_PATHS: a keyword for each plain step, and a keyword and a name for each block with a name of its own.
    """
    if not one_command(command):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    if len(words) < 2 or words[0] not in ("set", "delete"):
        return False
    words = words[1:]
    for allowed in WRITE_PATHS:
        index = 0
        for step in allowed:
            keyword = step[0] if isinstance(step, tuple) else step
            if index >= len(words) or words[index] != keyword:
                break
            index += 1
            if isinstance(step, tuple):
                if index >= len(words):
                    break
                index += 1                       # the block's name
        else:
            return True
    return False


def check_writable(path):
    """Raise ValueError unless the agent may write to `path`."""
    if writable(path):
        return path
    raise ValueError(f"the agent may not write to {'/'.join(str(s) for s in _norm(path))}: that part of the "
                     f"router's configuration is not on the write allow-list")


# --- the read side -------------------------------------------------------------------------------------------

# The commands the agent may run to read. This is the list in agent/edgeos.py; it is repeated here so
# that this module can be read on its own, and the test checks the two agree.
READ_COMMANDS = (
    "show version",
    "show system uptime",
    "show system memory",
    "show hardware cpu",
    "show interfaces",
    "show interfaces detail",
    "show interfaces ethernet eth0 physical",
    "show interfaces ethernet eth1 physical",
    "show interfaces ethernet eth2 physical",
    "show arp",
    "show dhcp leases",
    "show dhcp statistics",
    "show ip route",
    "show ubnt offload",
    "show configuration",
)

# The commands that change the router, and that the agent may therefore only run through the write
# path (agent/edgeos_apply.py) and never through a read session.
WRITE_COMMANDS = ("configure", "commit", "commit-confirm", "confirm", "save", "set", "delete", "reset")


def is_write(command):
    """Whether a command changes the router.

    The check is on the first word of the command, so `set interfaces ...` is a write and
    `show interfaces` is not. It is used by the read session to refuse anything that changes the
    router, and by the tests.
    """
    first = str(command).strip().split(None, 1)
    if not first:
        return False
    return first[0] in WRITE_COMMANDS


def check_read(command):
    """Raise ValueError unless the command is a read on the read allow-list.

    This is the read path's own check. The read session in agent/edgeos.py has the same one
    (`check_command`); this function is here so that the least-privilege design can be read on its own
    and tested on its own.
    """
    if command in READ_COMMANDS:
        return command
    raise ValueError(f"not sent: the agent's read path may only run the commands on its allow-list: {command!r}")


# --- the login -----------------------------------------------------------------------------------------------

# The user's own group must be `vyattacfg`: the transaction's files belong to that group, or no other
# administrator can change them afterwards.
CONFIG_GROUP = "vyattacfg"

# The ways a login can be made. Only the key one is allowed.
AUTH_METHODS = ("key",)


def check_auth(method):
    """Raise ValueError unless the authentication method is one the agent allows."""
    if method not in AUTH_METHODS:
        raise ValueError(f"the agent authenticates with a key only, not with {method!r}")
    return method


def check_group(group):
    """Raise ValueError unless the user's primary group is `vyattacfg`."""
    if group != CONFIG_GROUP:
        raise ValueError(f"the agent's user must have {CONFIG_GROUP} as its primary group, not {group!r}: "
                         f"the configuration files would belong to the wrong group and no other administrator "
                         f"could change them")
    return group


def login_plan(env):
    """The login the agent makes, as plain data: the role, the method and the group.

    This is what the agent's log line says at start, and what the tests check.
    """
    return {
        "role": AGENT_ROLE,
        "role_reason": AGENT_ROLE_REASON,
        "auth": "key",
        "group": CONFIG_GROUP,
        "host": env.get("EDGEOS_HOST"),
        "port": int(env.get("EDGEOS_PORT", "22") or 22),
        "user": env.get("EDGEOS_USER"),
        "key": env.get("EDGEOS_KEY"),
        "password_used": False,
    }


# --- the key -------------------------------------------------------------------------------------------------

# A key path that is a file the agent can read, and that is not a world-readable file: a private key
# that anyone on the machine can read is a private key that anyone on the machine can use.
def check_key(path):
    """Raise ValueError unless the key is a readable private key file that is not world-readable."""
    if not path:
        raise ValueError("no SSH key is configured; the agent authenticates with a key only")
    try:
        mode = os.stat(path).st_mode & 0o077
    except OSError as exc:
        raise ValueError(f"the SSH key {path!r} cannot be read: {exc.strerror}") from None
    if mode:
        raise ValueError(f"the SSH key {path!r} is readable by others (mode {mode:03o}); "
                         f"chmod 600 it before the agent uses it")
    return path


# The shape of a private key file's first line, so a public key or a certificate is refused.
PRIVATE_KEY = re.compile(r"^-----BEGIN [A-Z ]*PRIVATE KEY-----")


def looks_private(path):
    """Whether the file at `path` looks like a private key (and not a public key or a certificate)."""
    try:
        with open(path, "r", errors="replace") as fh:
            first = fh.readline().strip()
    except OSError:
        return False
    return bool(PRIVATE_KEY.match(first))
