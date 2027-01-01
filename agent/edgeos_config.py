"""EdgeOS configuration -> plain data: the parser for `show configuration` (docs/edgeos.md).

The EdgeOS CLI writes its configuration in Vyatta's brace format:

    interfaces {
        ethernet eth1 {
            address 198.18.1.1/27
            description LAN
            vif 20 {
                address 198.18.2.2/25
            }
        }
    }

A line is one of four things:

  * a section: a keyword alone, or a keyword and a name, followed by `{ ... }`;
  * a leaf: a keyword and a value;
  * a list entry: a keyword and a name, followed by `{ ... }` (a `rule 1 { }`, a `static-mapping NAME { }`);
  * a quote or a comment, which the parser leaves as it is.

This module parses that text into a tree of nodes. It does not use regular expressions to find the
braces: the nesting is read with a small scanner that tracks the depth and the quotes, so a value that
contains a brace (`description "a { b"`) cannot break the tree. The tree is then walked by the
readers below, each of which knows one part of the configuration.

Nothing here talks to a device, and nothing here can write to one: this module only reads text.
"""

import re


class ConfigError(ValueError):
    """The configuration text is not what the parser was written for."""


class Node:
    """One line of the configuration.

    A node is a leaf (a keyword and its value) or a block (a keyword, maybe with a name, and its
    children). A block with a name is a list entry: `rule 1 { ... }`, `static-mapping NAME { ... }`.

    `kind` is one of "leaf" or "section". `key` is the keyword, `name` the name that follows it
    (None for a keyword with no name), and `value` the value of a leaf (None for a block).
    """

    __slots__ = ("kind", "key", "name", "value", "children", "line")

    def __init__(self, kind, key, name=None, value=None, children=None, line=0):
        self.kind = kind
        self.key = key
        self.name = name
        self.value = value
        self.children = children if children is not None else []
        self.line = line

    @property
    def is_list_entry(self):
        """Whether this block is a list entry: a keyword with a name of its own."""
        return self.kind == "section" and self.name is not None

    # --- the tree, walked ---

    def child(self, key, name=None):
        """The first child with that keyword (and that name, when one is given)."""
        for node in self.children:
            if node.key == key and (name is None or node.name == name):
                return node
        return None

    def named(self, key, name):
        """The child with that keyword and that name. The name may be None: a block with no name."""
        for node in self.children:
            if node.key == key and node.name == name:
                return node
        return None

    def children_of(self, key):
        """Every child with that keyword, in the order the configuration has them."""
        return [node for node in self.children if node.key == key]

    def find(self, path):
        """The node at a path of keywords: node.find(("interfaces", ("ethernet", "eth0"))).

        A path step is a keyword, or a (keyword, name) pair for a block with a name of its own.
        """
        node = self
        for step in path:
            if isinstance(step, tuple):
                key, name = step
                node = node.named(key, name)
            else:
                node = node.child(step)
            if node is None:
                return None
        return node

    def value_of(self, key, default=None):
        """The value of the first child with that keyword, or `default`.

        A child that is a block with a name of its own has that name as its value: `start 198.18.2.10
        { ... }` is the start address 198.18.2.10.
        """
        node = self.child(key)
        if node is None:
            return default
        if node.kind == "leaf":
            return node.value
        return node.name if node.name is not None else default

    def block_of(self, key, default=None):
        """The first child with that keyword, as a block (or `default` when it is a leaf)."""
        node = self.child(key)
        if node is None or node.kind != "section":
            return default
        return node

    def int_of(self, key, default=None):
        """The value of the first child with that keyword, as an int, or `default`."""
        value = self.value_of(key)
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    def bool_of(self, key, default=None):
        """The value of the first child with that keyword, as a bool: "enable" is True.

        EdgeOS writes a boolean as a bare keyword (`disable`) or as `enable`/`disable`. A bare
        keyword with no value is True (`disable` alone means the feature is off, so this is only
        used for keywords that are on by their presence).
        """
        node = self.child(key)
        if node is None:
            return default
        if node.kind == "leaf":
            if node.value is None:
                return True
            return str(node.value).lower() in ("enable", "enabled", "true", "yes")
        return default

    def __repr__(self):
        if self.kind == "leaf":
            return f"Node(leaf {self.key}={self.value!r})"
        if self.name is not None:
            return f"Node(block {self.key} {self.name!r}, {len(self.children)} children)"
        return f"Node(block {self.key}, {len(self.children)} children)"


# A quoted string: "..." with a backslash escape inside.
QUOTED = re.compile(r'^"(?:[^"\\]|\\.)*"$')
# A value that is one word (a keyword, an address, a number).
WORD = re.compile(r"^[^\s{}=]+$")


def _split_line(line):
    """The parts of one configuration line: (kind, keyword, name-or-value, opens_a_block).

    The name and the value are told apart by what follows: a line that opens a block has a name
    (the keyword alone may have one too: `rule 1 { ... }`), and a leaf has a value. A keyword
    alone (`disable`) is a leaf with no value.
    """
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    # The keyword: the first word.
    match = re.match(r"^(\S+)", text)
    if not match:
        return None
    key = match.group(1)
    rest = text[match.end():].strip()
    if not rest:
        return ("leaf", key, None, False)
    if rest == "{":
        return ("section", key, None, True)
    if rest.endswith("{"):
        # "name {" -- a block with a name of its own.
        name = rest[:-1].strip()
        if not name:
            return None
        return ("section", key, name, True)
    # A leaf. The value may be quoted and may hold spaces.
    if rest.startswith('"'):
        # Find the closing quote, honouring the escapes.
        i = 1
        while i < len(rest):
            if rest[i] == "\\":
                i += 2
                continue
            if rest[i] == '"':
                break
            i += 1
        if i >= len(rest):
            return None       # an unterminated quote: not a line this parser knows
        value = rest[:i + 1]
        if rest[i + 1:].strip():
            return None       # something after the quoted value: not a line this parser knows
        return ("leaf", key, value, False)
    # Several words: a value with spaces but no quotes ("--keepalive 10 120" is one option with
    # two arguments, and EdgeOS writes it as one line).
    return ("leaf", key, rest, False)


def _unquote(value):
    """A quoted value without its quotes and with the escapes read."""
    if value is None:
        return None
    if len(value) >= 2 and QUOTED.match(value):
        body = value[1:-1]
        out, i = [], 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                out.append(body[i + 1])
                i += 2
                continue
            out.append(body[i])
            i += 1
        return "".join(out)
    return value


def parse(text):
    """The configuration as a tree of nodes. The root's children are the top-level sections.

    The braces are read with a scanner, not with regular expressions: the scanner tracks the
    quotes, so a value that holds a brace does not open or close a block, and a line that opens a
    block is the one whose text ends with `{` outside a quote.

    The first line of a capture is the command the shell echoed ("$ show configuration"); it is
    dropped, as the other parsers in edgeos_parse.py drop it.
    """
    root = Node("section", "")
    stack = [root]
    for number, raw in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), start=1):
        stripped = raw.strip()
        if number == 1 and stripped.startswith("$"):
            continue        # the command the shell echoed
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "}":
            if len(stack) == 1:
                raise ConfigError(f"line {number}: a closing brace with nothing open")
            stack.pop()
            continue
        if stripped == "{":
            raise ConfigError(f"line {number}: a block with no keyword")
        parts = _split_line(stripped)
        if parts is None:
            # The line itself is not in the message: a malformed line may hold a secret, and an
            # exception message ends up in the log. The line number is enough to find it.
            raise ConfigError(f"line {number}: not a configuration line")
        kind, key, rest, opens = parts
        node = Node(kind, key, name=_unquote(rest) if kind == "section" else None,
                    value=_unquote(rest) if kind == "leaf" else None, line=number)
        stack[-1].children.append(node)
        if opens:
            stack.append(node)
    if len(stack) != 1:
        raise ConfigError(f"{len(stack) - 1} block(s) are not closed")
    return root


def path(root, *steps):
    """The node at a path of keywords under `root`."""
    return root.find(steps)


# The leaves whose value is a secret. The router's configuration holds the passwords, the SNMP
# community and the SSH keys of its users; the seed has no use for any of them, and the text that
# holds them should not travel further than the parser.
SECRET_KEYS = (
    "encrypted-password",
    "plaintext-password",
    "community",
    "key",
    "connection",       # the UNMS connection string
    "secret",
)


def scrub(text):
    """The configuration text with the secret values replaced by a marker.

    `show configuration` prints the router's passwords, its SNMP community and its users' SSH keys.
    The seed does not read any of them, but the text is in the agent's memory between the read and
    the parse, and an exception message or a log line could carry it. This replaces the value of
    every secret-bearing leaf before anything else sees the text.

    Only the value is replaced, never the keyword, and the shape of the configuration is kept: the
    parser still sees a `system login` block and still knows that the router has those users. A
    line that opens a block keeps its brace: `community <secret> {` becomes
    `community <REDACTED> {`, not a line without a brace.
    """
    out = []
    for line in text.split("\n"):
        stripped = line.strip()
        parts = stripped.split(None, 1)
        keyword = parts[0] if parts else ""
        if keyword in SECRET_KEYS and len(parts) > 1:
            indent = line[:len(line) - len(line.lstrip())]
            # The value is everything up to the brace that opens a block, when there is one.
            rest = parts[1]
            brace = rest.rstrip().endswith("{")
            out.append(f"{indent}{keyword} <REDACTED>" + (" {" if brace else ""))
        else:
            out.append(line)
    return "\n".join(out)
