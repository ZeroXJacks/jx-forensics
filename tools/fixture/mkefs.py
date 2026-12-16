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

Usage: mkefs.py IN_IMAGE OUT_IMAGE
"""
import struct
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


def efs_stream(thumbprint, user, container, provider, fek_len=256):
    """A `$EFS` stream with one DDF entry and no recovery agent."""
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


def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: mkefs.py IN_IMAGE OUT_IMAGE")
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

    attrs.append(logged_utility("$EFS", efs_stream(THUMBPRINT, USER_NAME, CONTAINER, PROVIDER),
                                next_id))
    image[base:base + REC] = build_record(TARGET_RECORD, sequence, attrs, flags)
    open(sys.argv[2], "wb").write(bytes(image))
    print("record %d: $DATA marked encrypted, $EFS stream of %d bytes"
          % (TARGET_RECORD, len(efs_stream(THUMBPRINT, USER_NAME, CONTAINER, PROVIDER))))
    print("certificate %s, user %s, 1 DDF, 0 DRF" % (THUMBPRINT.hex(), USER_NAME))


if __name__ == "__main__":
    main()
