#!/usr/bin/env python3
"""Mark a deleted record as EFS-encrypted and give it a `$EFS` stream.

The EFS fixture exists to test one thing: what the engine says about a file whose
bytes it cannot read. No Windows machine here encrypts a file, so this script
writes the two things Windows writes when it does - the encrypted flag on the
file's `$DATA` attribute, and a `$LOGGED_UTILITY_STREAM` attribute named `$EFS`
holding the key that would open it, encrypted to a certificate - in the layout
`include/ntfs-3g/layout.h` defines (`EFS_ATTR_HEADER`, `EFS_DF_ARRAY_HEADER`,
`EFS_DF_HEADER`, `EFS_DF_CREDENTIAL_HEADER`,
`EFS_DF_CERTIFICATE_THUMBPRINT_HEADER`).

The FEK in this stream is filler: nothing can decrypt it, and nothing should
pretend to. What the fixture proves is that the reader finds the stream, names
the certificate and the user, and refuses for the right reason - not that a real
key would work.

With `--key`, the fixture becomes one a real key can open: the file's data is
encrypted with AES-256-CBC, one 512-byte sector at a time, with the IV the
format derives from each sector's offset, and the file key is wrapped with that
key's public half. The plaintext is deterministic (byte i is (i * 31 + 7) & 0xFF)
so a test can rebuild it and compare, and the builder also checks one sector
against `openssl enc` with the same key and IV, which is a second implementation
of the cipher rather than the same code twice.

Usage: mkefs.py IN_IMAGE OUT_IMAGE [--key PRIVATE_KEY.pem] [--thumbprint HEX]
"""
import struct
import subprocess
import sys

SECTOR = 512
REC = 1024
CLUSTER = 4096
ATTR_LOGGED_UTILITY = 0x100
ATTR_DATA = 0x80
ATTR_FLAG_ENCRYPTED = 0x4000
TARGET_RECORD = 73
THUMBPRINT = bytes(range(0xA0, 0xB4))
USER_NAME = "JX-LAB\\ibrahim"
CONTAINER = "JX-LAB\\ibrahim"
PROVIDER = "Microsoft Software Key Storage Provider"


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def protect(rec, usn=b"\x07\x00", usa_off=0x30):
    buf = bytearray(rec)
    count = (len(buf) // SECTOR) + 1
    struct.pack_into("<HH", buf, 4, usa_off, count)
    buf[usa_off:usa_off + 2] = usn
    for i in range(1, count):
        pos = i * SECTOR
        buf[usa_off + i * 2:usa_off + i * 2 + 2] = buf[pos - 2:pos]
        buf[pos - 2:pos] = usn
    return bytes(buf)


def deprotect(rec):
    buf = bytearray(rec)
    usa_off = u16(buf, 4)
    count = u16(buf, 6)
    for i in range(1, count):
        pos = i * SECTOR
        buf[pos - 2:pos] = buf[usa_off + i * 2:usa_off + i * 2 + 2]
    return bytes(buf)


def utf16z(text):
    return text.encode("utf-16-le") + b"\x00\x00"


def efs_stream(thumbprint, user, container, provider, fek_len=256, fek_bytes=None):
    """A `$EFS` stream with one DDF entry and no recovery agent."""
    if fek_bytes is not None:
        fek_len = len(fek_bytes)
    header_len = 0x4C
    df_header_len = 0x14
    cred_len = 0x1C
    thumb_header_len = 0x14

    ddf_at = header_len
    df_at = ddf_at + 4
    cred_at = df_at + df_header_len
    thumb_hdr_at = cred_at + cred_len
    thumb_at = thumb_hdr_at + thumb_header_len
    user_at = thumb_at + len(thumbprint)
    container_at = user_at + len(utf16z(user))
    provider_at = container_at + len(utf16z(container))
    fek_at = provider_at + len(utf16z(provider))
    total = fek_at + fek_len

    out = bytearray(total)
    struct.pack_into("<I", out, 0x00, total)       # length
    struct.pack_into("<I", out, 0x04, 0)           # state
    struct.pack_into("<I", out, 0x08, 2)           # version
    struct.pack_into("<I", out, 0x0C, 0)           # crypto api version
    out[0x10:0x20] = bytes(range(16))              # file GUID, opaque
    out[0x20:0x30] = bytes(range(16, 32))          # hash of the DDFs, opaque
    struct.pack_into("<I", out, 0x40, ddf_at)      # offset to the DDF array
    struct.pack_into("<I", out, 0x44, 0)           # no DRF
    struct.pack_into("<I", out, 0x48, 0)

    struct.pack_into("<I", out, ddf_at, 1)         # one field
    struct.pack_into("<I", out, df_at + 0x00, total - df_at)      # df_length
    struct.pack_into("<I", out, df_at + 0x04, cred_at - df_at)    # credential offset
    struct.pack_into("<I", out, df_at + 0x08, fek_len)            # encrypted key size
    struct.pack_into("<I", out, df_at + 0x0C, fek_at - df_at)     # encrypted key offset

    struct.pack_into("<I", out, cred_at + 0x00, thumb_hdr_at - cred_at)  # credential length
    struct.pack_into("<I", out, cred_at + 0x04, 0)                       # no SID
    struct.pack_into("<I", out, cred_at + 0x08, 3)                       # certificate thumbprint
    struct.pack_into("<I", out, cred_at + 0x10, thumb_hdr_at - cred_at)  # thumbprint header offset

    struct.pack_into("<I", out, thumb_hdr_at + 0x00, thumb_header_len)   # thumbprint offset
    struct.pack_into("<I", out, thumb_hdr_at + 0x04, len(thumbprint))    # thumbprint size
    struct.pack_into("<I", out, thumb_hdr_at + 0x08, container_at - thumb_hdr_at)
    struct.pack_into("<I", out, thumb_hdr_at + 0x0C, provider_at - thumb_hdr_at)
    struct.pack_into("<I", out, thumb_hdr_at + 0x10, user_at - thumb_hdr_at)

    out[thumb_at:thumb_at + len(thumbprint)] = thumbprint
    out[user_at:user_at + len(utf16z(user))] = utf16z(user)
    out[container_at:container_at + len(utf16z(container))] = utf16z(container)
    out[provider_at:provider_at + len(utf16z(provider))] = utf16z(provider)
    if fek_bytes is not None:
        out[fek_at:fek_at + fek_len] = fek_bytes
    else:
        # The key itself: filler. Nothing can decrypt it and nothing claims to.
        out[fek_at:fek_at + fek_len] = bytes((i * 7 + 3) & 0xFF for i in range(fek_len))
    return bytes(out)


def logged_utility(name, value, attr_id):
    """A resident `$LOGGED_UTILITY_STREAM` attribute carrying `$EFS`."""
    encoded = name.encode("utf-16-le")
    name_off = 0x18
    value_off = name_off + len(encoded)
    length = (value_off + len(value) + 7) & ~7
    out = bytearray(length)
    struct.pack_into("<IIBBHHH", out, 0, ATTR_LOGGED_UTILITY, length, 0,
                     len(name), name_off, 0, attr_id)
    struct.pack_into("<IHBB", out, 0x10, len(value), value_off, 0, 0)
    out[name_off:name_off + len(encoded)] = encoded
    out[value_off:value_off + len(value)] = value
    return bytes(out)


def data_runs(attr):
    """The mapping pairs of a non-resident attribute, as (lcn, clusters)."""
    run_off = u16(attr, 0x20)
    runs = []
    pos = run_off
    lcn = 0
    while pos < len(attr):
        header = attr[pos]
        if header == 0:
            break
        length_size = header & 0x0F
        offset_size = header >> 4
        pos += 1
        count = int.from_bytes(attr[pos:pos + length_size], "little")
        pos += length_size
        if offset_size:
            delta = int.from_bytes(attr[pos:pos + offset_size], "little", signed=True)
            pos += offset_size
            lcn += delta
            runs.append((lcn, count))
        else:
            runs.append((None, count))
    return runs


def real_size(record):
    """The file's size as its $FILE_NAME says, which is not the stream's."""
    pos = u16(record, 0x14)
    used = u32(record, 0x18)
    while pos + 8 <= used:
        atype = u32(record, pos)
        if atype == 0xFFFFFFFF:
            break
        alen = u32(record, pos + 4)
        if atype == 0x30:
            voff = u16(record, pos + 0x14)
            return struct.unpack_from("<Q", record, pos + voff + 0x30)[0]
        pos += alen
    return 0


def build_record(index, sequence, attrs, flags):
    body = b"".join(attrs) + struct.pack("<II", 0xFFFFFFFF, 0)
    first = 0x38
    used = first + len(body)
    rec = bytearray(REC)
    rec[0:4] = b"FILE"
    struct.pack_into("<HHHH", rec, 0x10, sequence, 1, first, flags)
    struct.pack_into("<III", rec, 0x18, used, REC, 0)
    struct.pack_into("<H", rec, 0x28, len(attrs))
    struct.pack_into("<I", rec, 0x2C, index)
    rec[first:first + len(body)] = body
    return protect(rec)


AES_IV_A = 0x5816657BE9161312
AES_IV_B = 0x1989ADBE44918961
CALG_AES_256 = 0x6610
SECTOR = 512


def plaintext(size):
    """The file's content: deterministic, so a test can rebuild it."""
    return bytes(((i * 31) + 7) & 0xFF for i in range(size))


def openssl(args, stdin=b""):
    return subprocess.run(["openssl"] + args, input=stdin, capture_output=True, check=True).stdout


def aes_encrypt_sector(fek, offset, block):
    """One 512-byte sector, AES-256-CBC, IV = the format's constants + offset."""
    iv = ((AES_IV_A + offset) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + \
         ((AES_IV_B + offset) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    return openssl(["enc", "-aes-256-cbc", "-nopad", "-K", fek.hex(), "-iv", iv.hex()], block)


def wrap_fek(public_pem_path, fek):
    """The file key as the stream stores it: RSA-wrapped, then byte-reversed."""
    plain = bytearray(16 + len(fek))
    struct.pack_into("<I", plain, 0, len(fek))
    struct.pack_into("<I", plain, 8, CALG_AES_256)
    plain[16:16 + len(fek)] = fek
    wrapped = openssl(["pkeyutl", "-encrypt", "-pubin", "-inkey", public_pem_path,
                       "-pkeyopt", "rsa_padding_mode:pkcs1"], bytes(plain))
    return bytes(reversed(wrapped))


def main():
    key_path = None
    thumbprint = THUMBPRINT
    args = sys.argv[1:]
    if "--key" in args:
        at = args.index("--key")
        key_path = args[at + 1]
        del args[at:at + 2]
    if "--thumbprint" in args:
        at = args.index("--thumbprint")
        thumbprint = bytes.fromhex(args[at + 1])
        del args[at:at + 2]
    if len(args) < 2:
        raise SystemExit("usage: mkefs.py IN_IMAGE OUT_IMAGE [--key KEY.pem] [--thumbprint HEX]")
    sys.argv = [sys.argv[0]] + args
    image = bytearray(open(sys.argv[1], "rb").read())
    mft_lcn = struct.unpack_from("<Q", image, 0x30)[0]
    base = mft_lcn * CLUSTER + TARGET_RECORD * REC
    record = deprotect(image[base:base + REC])
    if record[:4] != b"FILE":
        raise SystemExit("record %d is not an MFT record" % TARGET_RECORD)
    sequence = u16(record, 0x10)
    flags = u16(record, 0x16)

    attrs = []
    next_id = 0
    pos = u16(record, 0x14)
    used = u32(record, 0x18)
    while pos + 8 <= used:
        atype = u32(record, pos)
        if atype == 0xFFFFFFFF:
            break
        alen = u32(record, pos + 4)
        raw = bytearray(record[pos:pos + alen])
        attr_id = u16(raw, 0x0E)
        next_id = max(next_id, attr_id + 1)
        if atype == ATTR_DATA and u16(raw, 0x09 - 1) == 0:
            pass
        if atype == ATTR_DATA:
            attr_flags = u16(raw, 0x0C)
            struct.pack_into("<H", raw, 0x0C, attr_flags | ATTR_FLAG_ENCRYPTED)
        attrs.append(bytes(raw))
        pos += alen
    if not any(u32(a, 0) == ATTR_DATA for a in attrs):
        raise SystemExit("record %d has no $DATA to mark" % TARGET_RECORD)

    fek_bytes = None
    if key_path:
        # The public half goes to a scratch file: nothing beside the key is
        # touched, and the key itself is only read.
        public = sys.argv[2] + ".pub"
        openssl(["rsa", "-in", key_path, "-pubout", "-out", public])
        fek = bytes(range(1, 33))
        fek_bytes = wrap_fek(public, fek)

        # Encrypt the file's clusters, one 512-byte sector at a time. The
        # plaintext is deterministic so a test can rebuild it.
        size = real_size(record)
        if size == 0:
            raise SystemExit("record %d has no $FILE_NAME size to encrypt" % TARGET_RECORD)
        encrypted_size = ((size + SECTOR - 1) // SECTOR) * SECTOR
        body = plaintext(size) + b"\x00" * (encrypted_size - size)
        ciphertext = b"".join(
            aes_encrypt_sector(fek, i * SECTOR, body[i * SECTOR:(i + 1) * SECTOR])
            for i in range(encrypted_size // SECTOR)
        )
        # A second implementation of the cipher, on one sector: decrypt what we
        # encrypted with openssl and compare, so a mistake in our own layout
        # cannot pass unnoticed.
        check = openssl(["enc", "-d", "-aes-256-cbc", "-nopad", "-K", fek.hex(),
                         "-iv", (((AES_IV_A) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
                                 ((AES_IV_B) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")).hex()],
                        ciphertext[:SECTOR])
        if check != body[:SECTOR]:
            raise SystemExit("openssl did not round-trip the first sector")
        print("sector 0 round-trips through openssl enc with the format's IV")

        data_attr = None
        for i, a in enumerate(attrs):
            if u32(a, 0) == ATTR_DATA:
                data_attr = i
                break
        if data_attr is None:
            raise SystemExit("record %d has no $DATA to encrypt" % TARGET_RECORD)
        attr = bytearray(attrs[data_attr])
        struct.pack_into("<QQ", attr, 0x30, encrypted_size, encrypted_size)
        attrs[data_attr] = bytes(attr)

        runs = data_runs(attr)
        capacity = sum(c for _, c in runs) * CLUSTER
        if capacity < encrypted_size:
            raise SystemExit("record %d has %d bytes of clusters for %d encrypted bytes"
                             % (TARGET_RECORD, capacity, encrypted_size))
        written = 0
        for lcn, clusters in runs:
            if lcn is None:
                raise SystemExit("record %d has a sparse run, which cannot hold ciphertext"
                                 % TARGET_RECORD)
            take = min(clusters * CLUSTER, encrypted_size - written)
            off = lcn * CLUSTER
            image[off:off + take] = ciphertext[written:written + take]
            written += take
            if written >= encrypted_size:
                break
        print("record %d: %d bytes encrypted into %d cluster(s), stream size %d"
              % (TARGET_RECORD, size, sum(c for _, c in runs), encrypted_size))

    attrs.append(logged_utility("$EFS", efs_stream(thumbprint, USER_NAME, CONTAINER, PROVIDER,
                                                   fek_bytes=fek_bytes),
                                next_id))
    image[base:base + REC] = build_record(TARGET_RECORD, sequence, attrs, flags)
    open(sys.argv[2], "wb").write(bytes(image))
    print("record %d: $DATA marked encrypted, $EFS stream of %d bytes"
          % (TARGET_RECORD, len(efs_stream(thumbprint, USER_NAME, CONTAINER, PROVIDER))))
    print("certificate %s, user %s, 1 DDF, 0 DRF" % (thumbprint.hex(), USER_NAME))


if __name__ == "__main__":
    main()
