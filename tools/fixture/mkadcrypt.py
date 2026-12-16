#!/usr/bin/env python3
"""Wrap EWF segment files in AccessData AD encryption, the way FTK Imager does.

AD encryption is not part of EWF: FTK Imager writes the EWF bytes and then
encrypts each file with AES in counter mode, putting a header in front of the
first segment that holds the image key wrapped with a key derived from the
password. This script does the same thing from the published layout (libewf's
format description, "AD encryption"), so the reader can be tested against a
container no code of ours wrote.

Everything is deterministic - the salt and the image key come from fixed seeds -
so rebuilding the fixture gives the same bytes, and a diff of the fixture means
something.

Usage: mkadcrypt.py PASSWORD OUT_BASE IN_SEGMENT [IN_SEGMENT ...]

Each input segment is written as OUT_BASE plus the input's extension, so
`mkadcrypt.py secret out x.E01 x.E02` writes `out.E01` and `out.E02`, encrypted
with counters 0 and 1.
"""
import hashlib
import hmac
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SIGNATURE = b"ADCRYPT\x00"
HEADER_LEN = 512
ITERATIONS = 4000
SALT = hashlib.sha256(b"jx-forensics AD fixture salt").digest()[:16]
IMAGE_KEY = hashlib.sha256(b"jx-forensics AD fixture image key").digest()


def ctr_le(key: bytes, data: bytes, base: int) -> bytes:
    """AES-CTR with a 128-bit little-endian counter starting at `base`."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encrypt = cipher.encryptor()
    out = bytearray(len(data))
    for i in range(0, len(data), 16):
        counter = (base + i // 16).to_bytes(16, "little")
        stream = encrypt.update(counter)
        block = data[i:i + 16]
        for j, byte in enumerate(block):
            out[i + j] = byte ^ stream[j]
    return bytes(out)


def wrap_key(password: bytes) -> bytes:
    """The image key wrapped with a key derived from the password."""
    secret = hashlib.sha512(password).digest()
    pkey = hashlib.pbkdf2_hmac("sha1", secret, SALT, ITERATIONS, len(IMAGE_KEY))
    return ctr_le(pkey, IMAGE_KEY, 0), pkey


def main() -> None:
    if len(sys.argv) < 4:
        raise SystemExit(__doc__.strip())
    password = sys.argv[1].encode("utf-8")
    base = sys.argv[2]
    inputs = sys.argv[3:]

    wrapped, pkey = wrap_key(password)
    digest = hmac.digest(pkey, wrapped, "sha512")
    header = bytearray(HEADER_LEN)
    header[0:8] = SIGNATURE
    struct.pack_into("<I", header, 8, 1)              # version
    struct.pack_into("<I", header, 12, HEADER_LEN)    # offset of the data
    struct.pack_into("<h", header, 16, 0)             # one password
    struct.pack_into("<h", header, 18, -1)            # no raw keys
    struct.pack_into("<h", header, 20, -1)            # no certificates
    struct.pack_into("<H", header, 22, 0)             # reserved
    struct.pack_into("<I", header, 24, 3)             # AES-256
    struct.pack_into("<I", header, 28, 2)             # SHA-512
    struct.pack_into("<I", header, 32, ITERATIONS)
    struct.pack_into("<I", header, 36, len(SALT))
    struct.pack_into("<I", header, 40, len(IMAGE_KEY))
    struct.pack_into("<I", header, 44, len(digest))
    at = 48
    header[at:at + len(SALT)] = SALT
    at += len(SALT)
    header[at:at + len(wrapped)] = wrapped
    at += len(wrapped)
    header[at:at + len(digest)] = digest

    for index, path in enumerate(inputs):
        plain = open(path, "rb").read()
        name = base + "." + path.rsplit(".", 1)[-1]
        body = ctr_le(IMAGE_KEY, plain, index << 64)
        with open(name, "wb") as out:
            if index == 0:
                out.write(bytes(header))
            out.write(body)
        print(f"wrote {name}: {len(body)} bytes of ciphertext, segment {index}")


if __name__ == "__main__":
    main()
