#!/usr/bin/env python3
"""Generate the license fixtures both clients are tested against.

Run from the repo root:  python3 fixtures/make_fixtures.py

Every fixture is a real signed license (or a real corruption of one), so the
Python and Rust test suites assert the same outcomes against the same bytes.
Every fixture is also bound to a machine, because format version 2 requires it;
`expected.json` says which machine each one was minted for.
"""

from __future__ import annotations

import calendar
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from licensing import crypto, keys as keymod, licensefmt, machine  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures")
EMAIL = "buyer@example.com"
IAT = calendar.timegm((2026, 12, 1, 0, 0, 0))
EXP = calendar.timegm((2027, 12, 1, 0, 0, 0))
NOW = calendar.timegm((2026, 12, 13, 0, 0, 0))
PRO_FEATURES = list(licensefmt.PRO_FEATURES)

# The machine every fixture is minted for unless it says otherwise.
THIS_MACHINE_RAW = {
    "os_machine_id": "8f3c1e2a9b7d4c5e8f1a2b3c4d5e6f70",
    "dmi_product_uuid": "4C4C4544-0037-3010-8051-B4C04F4E4E31",
    "dmi_board_serial": "PF2AB1C2",
    "system_volume_id": "a4f1c2d3-5b6e-4f70-8192-a3b4c5d6e7f8",
}
# A different computer: nothing matches.
OTHER_MACHINE_RAW = {
    "os_machine_id": "0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f6",
    "dmi_product_uuid": "03000200-0400-0500-0006-000700080009",
    "dmi_board_serial": "CZC1234XYZ",
    "system_volume_id": "b5e2d3c4-6c7f-4081-92a3-b4c5d6e7f809",
}
# The same laptop after a clean OS reinstall that kept the system volume: the OS
# id changed, the firmware and the volume did not. Two facts still match.
REINSTALLED_RAW = dict(THIS_MACHINE_RAW, os_machine_id="b1a2c3d4e5f60718293a4b5c6d7e8f90")
# The same laptop with a new mainboard: the firmware pair changed, nothing else.
MAINBOARD_RAW = dict(
    THIS_MACHINE_RAW,
    dmi_product_uuid="4C4C4544-0037-3010-8051-B4C04F4E4E99",
    dmi_board_serial="PF2AB1C3",
)
# Another computer from the same batch: identical firmware, its own OS install
# and its own volume. This is what a copied licence looks like from here, and
# also what a wipe-and-reinstall looks like; the two cannot be told apart.
# The same laptop after the system volume was reformatted: only the volume changed.
VOLUME_RAW = dict(
    THIS_MACHINE_RAW,
    system_volume_id="d7a4f5e6-8e91-42a3-b4c5-d6e7f8091a2b",
)
BATCH_RAW = dict(
    THIS_MACHINE_RAW,
    os_machine_id="5e6f708192a3b4c5d6e7f8091a2b3c4d",
    system_volume_id="c6f3e4d5-7d80-4192-a3b4-c5d6e7f80912",
)


def write(name: str, text: str) -> None:
    path = os.path.join(FIXTURES, name)
    with open(path, "w") as handle:
        handle.write(text)


def rewrap(blob: bytes) -> str:
    return licensefmt.encode_license(blob[:-64], blob[-64:])


def main() -> int:
    key = keymod.load(os.path.join(ROOT, "keys", "signing-key-1.json"))
    seed = key["seed"]
    rogue_seed = bytes.fromhex("11" * 32)  # a key nobody trusts
    assert crypto.public_key(rogue_seed).hex() != key["public_key_hex"]

    machines = {
        "this": machine.components_from_raw(THIS_MACHINE_RAW),
        "other": machine.components_from_raw(OTHER_MACHINE_RAW),
        "reinstall": machine.components_from_raw(REINSTALLED_RAW),
        "mainboard": machine.components_from_raw(MAINBOARD_RAW),
        "volume": machine.components_from_raw(VOLUME_RAW),
        "batch": machine.components_from_raw(BATCH_RAW),
    }
    # A machine where only the OS id could be read: the binding has one component.
    machines["single"] = {"os_machine_id": machines["this"]["os_machine_id"]}

    def payload(*, bound_to="this", edition=licensefmt.EDITION_PERSONAL, **overrides):
        base = dict(
            email=EMAIL,
            order_ref="lemonsqueezy:5521",
            issued_at=IAT,
            expires_at=None,
            features=PRO_FEATURES,
            edition=edition,
            machine_binding=licensefmt.make_machine_field(machines[bound_to]),
        )
        base.update(overrides)
        return licensefmt.make_payload(**base)

    expected = []

    def add(name, *, now=NOW, app_major=1, expect="ok", features=None, on="this",
            edition=licensefmt.EDITION_PERSONAL, note=""):
        expected.append({"file": name, "now": now, "app_major": app_major, "expect": expect,
                         "features": features, "machine": on, "edition": edition, "note": note})

    # 1. the happy path
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("valid.license", text)
    add("valid.license", features=PRO_FEATURES, note="perpetual Pro license, key id 1")

    # 2. a time limited license that is still valid
    text, _ = licensefmt.sign_license(payload(expires_at=EXP), key["key_id"], seed)
    write("valid_time_limited.license", text)
    add("valid_time_limited.license", features=PRO_FEATURES, note=f"expires {EXP}")

    # 3. expired
    text, _ = licensefmt.sign_license(
        payload(issued_at=calendar.timegm((2025, 1, 1, 0, 0, 0)),
                expires_at=calendar.timegm((2026, 1, 1, 0, 0, 0))),
        key["key_id"], seed)
    write("expired.license", text)
    add("expired.license", expect="E_EXPIRED", note="expired 2026-01-01")

    # 4. one payload bit flipped
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    blob = bytearray(licensefmt.decode_container(text)[0] + licensefmt.decode_container(text)[1])
    blob[40] ^= 0x01
    write("tampered_payload.license", rewrap(bytes(blob)))
    add("tampered_payload.license", expect="E_SIG", note="one bit flipped inside the payload")

    # 5. one signature bit flipped
    blob = bytearray(licensefmt.decode_container(text)[0] + licensefmt.decode_container(text)[1])
    blob[-1] ^= 0x80
    write("tampered_signature.license", rewrap(bytes(blob)))
    add("tampered_signature.license", expect="E_SIG", note="one bit flipped inside the signature")

    # 6. correctly formed, signed by a key the client does not have
    text, _ = licensefmt.sign_license(payload(), key["key_id"], rogue_seed)
    write("wrong_key.license", text)
    add("wrong_key.license", expect="E_SIG", note="signed by an untrusted key that claims key id 1")

    # 7. signed by the right key but claiming a key id the client does not know
    text, _ = licensefmt.sign_license(payload(), 9, seed)
    write("unknown_key.license", text)
    add("unknown_key.license", expect="E_KEY", note="key id 9 is not embedded")

    # 8. valid signature over a non-canonical payload
    message_payload = dict(payload())
    loose = json.dumps(message_payload, indent=2)  # spaces, newlines, unsorted keys
    body = loose.encode()
    message = licensefmt.MAGIC + bytes([licensefmt.FORMAT_VERSION, 1]) + len(body).to_bytes(4, "big") + body
    signature = crypto.sign(seed, message)
    write("noncanonical.license", licensefmt.encode_license(message, signature))
    add("noncanonical.license", expect="E_CANON", note="pretty-printed payload, correctly signed")

    # 9. a future format version
    body = licensefmt.canonical_json(payload())
    future = licensefmt.FORMAT_VERSION + 1
    message = licensefmt.MAGIC + bytes([future, 1]) + len(body).to_bytes(4, "big") + body
    signature = crypto.sign(seed, message)
    write("unknown_version.license", licensefmt.encode_license(message, signature))
    add("unknown_version.license", expect="E_VERSION",
        note=f"format version byte = {future}, one newer than this build")

    # 10. a license for a different product
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    message, signature = licensefmt.decode_container(text)
    key_id, body = licensefmt.split_message(message)
    altered = json.loads(body)
    altered["product"] = "undelete-lite"
    body = licensefmt.canonical_json(altered)
    message = licensefmt.MAGIC + bytes([licensefmt.FORMAT_VERSION, key_id]) + len(body).to_bytes(4, "big") + body
    write("wrong_product.license", licensefmt.encode_license(message, crypto.sign(seed, message)))
    add("wrong_product.license", expect="E_PRODUCT", note="product is undelete-lite")

    # 11. truncated file
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("truncated.license", text[: len(text) // 2])
    add("truncated.license", expect="E_CONTAINER", note="file cut in half")

    # 12. not a license at all
    write("not_a_license.license", "hello world\n")
    add("not_a_license.license", expect="E_CONTAINER", note="plain text")

    # 13. a valid license opened by a newer major build
    text, _ = licensefmt.sign_license(payload(expires_at=EXP), key["key_id"], seed)
    write("app_too_new.license", text)
    add("app_too_new.license", app_major=2, expect="E_APPVERSION", note="license covers major 1, app is 2.x")

    # 14. duplicate JSON keys, correctly signed
    body = b'{"edition":"pro","edition":"pro","email_sha256":"' + payload()["email_sha256"].encode() + b'"}'
    message = licensefmt.MAGIC + bytes([licensefmt.FORMAT_VERSION, 1]) + len(body).to_bytes(4, "big") + body
    write("duplicate_keys.license", licensefmt.encode_license(message, crypto.sign(seed, message)))
    add("duplicate_keys.license", expect="E_CANON", note="duplicate JSON key")

    # 15. a trimmed feature set
    text, _ = licensefmt.sign_license(payload(features=["scan.carve"]), key["key_id"], seed)
    write("single_feature.license", text)
    add("single_feature.license", features=["scan.carve"], note="only scan.carve licensed")

    # 16. a real license, minted for a different computer
    text, _ = licensefmt.sign_license(payload(bound_to="other"), key["key_id"], seed)
    write("wrong_machine.license", text)
    add("wrong_machine.license", expect="E_MACHINE",
        note="valid license copied to another computer")

    # 17. the same laptop after a clean OS reinstall that kept the system volume
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("os_reinstalled.license", text)
    add("os_reinstalled.license", on="reinstall", features=PRO_FEATURES,
        note="OS reinstalled, volume kept: OS id changed, firmware and volume match (2 of 3 facts)")

    # 17b. the same laptop with a replaced mainboard: the firmware fact is gone,
    # the OS id and the volume still match, so an honest repair stays licensed
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("mainboard_replaced.license", text)
    add("mainboard_replaced.license", on="mainboard", features=PRO_FEATURES,
        note="mainboard replaced: firmware fact changed, OS id and volume match (2 of 3 facts)")

    # 17bb. the same laptop after its system volume was reformatted: the volume
    # fact is gone, the OS id and the firmware still match
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("volume_reformatted.license", text)
    add("volume_reformatted.license", on="volume", features=PRO_FEATURES,
        note="system volume reformatted: volume fact changed, OS id and firmware match (2 of 3 facts)")

    # 17c. the same licence on another computer from the same batch: identical
    # firmware, different OS install and volume, so one fact matches and it is
    # refused. A wipe-and-reinstall looks exactly like this and is also refused.
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    write("batch_copy.license", text)
    add("batch_copy.license", on="batch", expect="E_MACHINE",
        note="copied to a batch sibling with identical firmware: one fact matches, refused")

    # 18. a machine where only one component was readable, so one has to match
    text, _ = licensefmt.sign_license(payload(bound_to="single"), key["key_id"], seed)
    write("single_component.license", text)
    add("single_component.license", on="single", features=PRO_FEATURES,
        note="only the OS id was readable at activation, threshold 1")

    # 19. a payload with no machine object at all, correctly signed
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    message, signature = licensefmt.decode_container(text)
    key_id, body = licensefmt.split_message(message)
    altered = json.loads(body)
    del altered["machine"]
    body = licensefmt.canonical_json(altered)
    message = licensefmt.MAGIC + bytes([licensefmt.FORMAT_VERSION, key_id]) + len(body).to_bytes(4, "big") + body
    write("unbound.license", licensefmt.encode_license(message, crypto.sign(seed, message)))
    add("unbound.license", expect="E_FIELDS", note="no machine object (a version 1 style license)")

    # 20. the business edition: same features, different right to use it
    text, _ = licensefmt.sign_license(
        payload(edition=licensefmt.EDITION_COMMERCIAL), key["key_id"], seed)
    write("commercial.license", text)
    add("commercial.license", features=PRO_FEATURES, edition=licensefmt.EDITION_COMMERCIAL,
        note="commercial edition, same two features as personal")

    # 21. an edition this build does not know how to honour
    text, _ = licensefmt.sign_license(payload(), key["key_id"], seed)
    message, signature = licensefmt.decode_container(text)
    key_id, body = licensefmt.split_message(message)
    altered = json.loads(body)
    altered["edition"] = "education"
    altered["terms"] = "education: whatever a build that knows this edition says"
    body = licensefmt.canonical_json(altered)
    message = licensefmt.MAGIC + bytes([licensefmt.FORMAT_VERSION, key_id]) + len(body).to_bytes(4, "big") + body
    write("unknown_edition.license", licensefmt.encode_license(message, crypto.sign(seed, message)))
    add("unknown_edition.license", expect="E_EDITION", note="edition 'education', correctly signed")

    document = {
        "machines": {
            name: {"components": components, "code": machine.code(components),
                   "threshold": machine.threshold_for(components)}
            for name, components in machines.items()
        },
        "fixtures": expected,
    }
    with open(os.path.join(FIXTURES, "expected.json"), "w") as handle:
        json.dump({"now_default": NOW, **document}, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print(f"wrote {len(expected)} fixtures to {FIXTURES}")
    print(f"iat={IAT} exp={EXP} now={NOW}")
    print(f"trusted public key: {key['public_key_hex']}")
    for name, components in machines.items():
        print(f"machine {name:9} {machine.code(components)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
