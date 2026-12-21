"""UniFi inform packet format: encode and decode.

A device POSTs one packet to http://<controller>:8080/inform and the controller answers with one in the
same format. Layout (big-endian), from the reverse-engineered notes in jk-5/unifi-inform-protocol and the
unofficial UniFi guide, checked against our own captures (docs/protocol.md):

    0   4  magic "TNBU"
    4   4  packet version (0)
    8   6  device MAC
    14  2  flags: 0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM
    16 16  IV
    32  4  payload version (1)
    36  4  payload length
    40  .  payload

Encryption is AES-128 with the device's authkey (32 hex characters): CBC with PKCS#7 padding, or GCM with
the 40-byte header as associated data and the 16-byte tag at the end of the payload. Compression is applied
before encryption. A device that is not adopted uses the well-known default key below.
"""

import os
import struct
import zlib

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import snappy
except ImportError:  # snappy is only needed if a peer sends it
    snappy = None

MAGIC = b"TNBU"
DEFAULT_KEY = "ba86f2bbe107c7c57eb5f2690775c712"

ENCRYPTED, ZLIB, SNAPPY, GCM = 0x01, 0x02, 0x04, 0x08
HEADER = struct.Struct(">4sI6sH16sII")  # 40 bytes


class InformError(ValueError):
    pass


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def mac_str(raw):
    return ":".join(f"{b:02x}" for b in raw)


def decode(packet, key_hex):
    """Return (header dict, payload bytes) for one packet. Raises InformError on a bad packet or key."""
    if len(packet) < HEADER.size:
        raise InformError("short packet")
    magic, pver, mac, flags, iv, dver, length = HEADER.unpack_from(packet)
    if magic != MAGIC:
        raise InformError("bad magic")
    body = packet[HEADER.size:HEADER.size + length]
    if len(body) != length:
        raise InformError("truncated payload")
    key = bytes.fromhex(key_hex)
    if flags & GCM:
        try:
            body = AESGCM(key).decrypt(iv, body, packet[:HEADER.size])
        except Exception as exc:
            raise InformError("GCM decrypt failed (wrong key?)") from exc
    elif flags & ENCRYPTED:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        body = dec.update(body) + dec.finalize()
        unpad = padding.PKCS7(128).unpadder()
        try:
            body = unpad.update(body) + unpad.finalize()
        except ValueError as exc:
            raise InformError("CBC padding bad (wrong key?)") from exc
    if flags & SNAPPY:
        if snappy is None:
            raise InformError("snappy payload but python-snappy is not installed")
        body = snappy.decompress(body)
    elif flags & ZLIB:
        body = zlib.decompress(body)
    hdr = {"packet_version": pver, "mac": mac_str(mac), "flags": flags, "payload_version": dver}
    return hdr, body


def encode(payload, mac, key_hex, flags=ENCRYPTED | GCM | ZLIB, packet_version=0, payload_version=1):
    """Build one packet. Default flags: zlib then AES-GCM."""
    body = payload
    if flags & SNAPPY:
        body = snappy.compress(body)
    elif flags & ZLIB:
        body = zlib.compress(body)
    iv = os.urandom(16)
    key = bytes.fromhex(key_hex)
    if flags & GCM:
        # GCM output is the ciphertext plus a 16-byte tag; the header (with that final length) is the AAD.
        length = len(body) + 16
        header = HEADER.pack(MAGIC, packet_version, mac_bytes(mac), flags, iv, payload_version, length)
        body = AESGCM(key).encrypt(iv, body, header)
        return header + body
    if flags & ENCRYPTED:
        pad = padding.PKCS7(128).padder()
        body = pad.update(body) + pad.finalize()
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        body = enc.update(body) + enc.finalize()
    header = HEADER.pack(MAGIC, packet_version, mac_bytes(mac), flags, iv, payload_version, len(body))
    return header + body
