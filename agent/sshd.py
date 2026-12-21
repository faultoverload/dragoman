"""The agent's SSH side: how a UniFi controller adopts a device.

When an admin presses Adopt, the controller logs in to the device over SSH with the factory login
(ubnt / ubnt) and runs a command that hands over the new inform URL and authkey (seen in the lab controller's
log: "SSH adopt ... uses_default_credentials[true]"). Without this the controller marks the device
ADOPT_FAILED and rejects its default-key informs.

This server accepts only that factory login, runs nothing: it parses the commands it recognises, answers
exit 0 to every command, and logs each one with any 32-hex key replaced by <key>. It listens on the lab's own
Docker network only (compose publishes no port), so nothing outside the stack can reach it.
"""

import asyncio
import logging
import os
import re
import shlex
import threading

import asyncssh

log = logging.getLogger("fakeswitch.ssh")
HEX_KEY = re.compile(r"\b[0-9a-fA-F]{32}\b")
USER, PASSWORD = "ubnt", "ubnt"


class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return username == USER and password == PASSWORD


def parse(command, on_adopt):
    """Act on the commands we understand. Returns the text to send back."""
    for part in re.split(r"[;&|]+", command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        if not words:
            continue
        name = os.path.basename(words[0])
        if name in ("syswrapper.sh", "mca-cli-op") and len(words) >= 3 and words[1] in ("set-adopt", "set-inform"):
            url = words[2]
            key = words[3] if words[1] == "set-adopt" and len(words) > 3 else None
            on_adopt(url, key)
    return ""


# The controller's SSH client is old (no ed25519 host keys), so offer RSA and ECDSA host keys and keep the
# older key exchanges and ciphers it may need. Lab only: the server is unreachable outside the stack.
HOST_KEYS = (("ssh_host_rsa_key", "ssh-rsa", {"key_size": 2048}), ("ssh_host_ecdsa_key", "ecdsa-sha2-nistp256", {}))
def _names(algs):
    return [a.decode("ascii") for a in algs]


LEGACY = dict(
    kex_algs=_names(asyncssh.kex.get_kex_algs()),
    encryption_algs=_names(asyncssh.encryption.get_encryption_algs()),
    mac_algs=_names(asyncssh.mac.get_mac_algs()),
    signature_algs=_names(asyncssh.public_key.get_public_key_algs()),
)


def start(on_adopt, state_dir, port=22):
    """Run the SSH server in a background thread."""

    async def handle(process):
        command = process.command or ""
        log.info("ssh command: %s", HEX_KEY.sub("<key>", command)[:300])
        out = parse(command, on_adopt)
        if out:
            process.stdout.write(out)
        process.exit(0)

    async def serve():
        paths = []
        for name, alg, kwargs in HOST_KEYS:
            path = os.path.join(state_dir, name)
            if not os.path.exists(path):
                asyncssh.generate_private_key(alg, **kwargs).write_private_key(path)
                os.chmod(path, 0o600)
            paths.append(path)
        await asyncssh.create_server(Server, "", port, server_host_keys=paths,
                                     process_factory=handle, encoding="utf-8", **LEGACY)
        log.info("ssh listening on port %d (factory login only)", port)
        await asyncio.Event().wait()

    thread = threading.Thread(target=lambda: asyncio.run(serve()), daemon=True, name="sshd")
    thread.start()
    return thread
