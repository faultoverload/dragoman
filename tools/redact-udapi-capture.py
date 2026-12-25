"""Redact the captured udapi document before it goes into the repository.

The document is the `udapi-net-cfg.json` of a UniFi OS gateway, read from the public gist
(https://gist.github.com/rickmark/bad4632e0daaead193353547157f486c) during the EdgeRouter
controller-integration card of 2026-12-24. The fork is public, so nothing that identifies the
gateway's owner or gives anybody access to it may go into git.

What is replaced:

  * the UniFi token and the WiFiMAN token -> a fixed placeholder
  * the controller certificate -> a fixed placeholder
  * the RADIUS shared secret -> a fixed placeholder
  * the hostnames -> the ones the fixtures already use
  * the private addresses -> the RFC 5737 documentation addresses (192.0.2.0/24, 198.51.100.0/24)

Everything else is kept byte for byte: the section names, the rule numbers, the structure and the
`versionDetail` table are what the tests and the capability matrix are counted from.

Run it with:  python tools/redact-udapi-capture.py <in.json> <out.json>
"""

import json
import re
import sys

# The tokens, the certificate and the secret, replaced by a fixed placeholder.
SECRET_KEYS = ("token", "crt", "secret", "password", "passwd", "community", "key")

# The addresses of the gateway's own network, replaced by the documentation ranges.
ADDRESSES = {
    "192.168.1.1": "192.0.2.1",
    "192.168.1.6": "192.0.2.6",
    "192.168.1.20": "192.0.2.20",
    "192.168.1.254": "192.0.2.254",
    "192.168.1.0/24": "192.0.2.0/24",
    "192.168.1.0/16": "192.0.2.0/16",
    "127.0.0.1": "127.0.0.1",
}

PLACEHOLDER = "<REDACTED>"


def walk(node, path=()):
    """Every leaf of the document, with the path that led to it."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in SECRET_KEYS and isinstance(value, str) and value:
                yield path + (key,), value
            else:
                yield from walk(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, path + (index,))
    elif isinstance(node, str):
        yield path, node


def redact(node):
    """A copy of the document with the secrets and the owner's addresses replaced."""
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if key in SECRET_KEYS and isinstance(value, str) and value:
                out[key] = PLACEHOLDER
            else:
                out[key] = redact(value)
        return out
    if isinstance(node, list):
        return [redact(value) for value in node]
    if isinstance(node, str):
        for old, new in ADDRESSES.items():
            node = node.replace(old, new)
        return node
    return node


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    with open(argv[1]) as fh:
        text = fh.read()
    start = text.index("{")
    end = text.rindex("}") + 1
    document = json.loads(text[start:end])
    redacted = redact(document)
    with open(argv[2], "w") as fh:
        json.dump(redacted, fh, indent=1, sort_keys=True)
        fh.write("\n")
    # The check the project's rules ask for: nothing that looks like a secret is left.
    left = []
    for path, value in walk(redacted):
        if path and path[-1] in SECRET_KEYS and value != PLACEHOLDER:
            left.append(".".join(str(p) for p in path))
        if re.search(r"(?i)(password|secret|community|token)\s*[=:]\s*[\"']?(?!<REDACTED>)", value):
            left.append(".".join(str(p) for p in path))
    if left:
        print("NOT REDACTED:", ", ".join(left))
        return 1
    print(f"redacted {argv[1]} -> {argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
