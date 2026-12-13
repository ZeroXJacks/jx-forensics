# The machine code: exact format

This is the wire contract between the app and the issuer. The app computes a
machine code from the machine it runs on and shows it; the buyer sends that code
with their receipt; the issuer turns it into a licence that names those hashes.
Both sides have to produce the same bytes for the same machine, so the layout,
the folding and the hashing are all fixed here and pinned by a shared test
vector at the end.

The engine owns the computation. The UI never computes a code; it asks the
engine and prints what it gets. This document exists so that the issuer's
implementation and the engine's implementation are the same implementation.

## 1. The four components, in fixed order

The index is part of the encoded bytes. A component is only ever **appended**,
never inserted, so codes minted today keep parsing after a component is added.

| index | name | Linux | Windows |
| --- | --- | --- | --- |
| 0 | `os_machine_id` | `/etc/machine-id`, fallback `/var/lib/dbus/machine-id` | `HKLM\SOFTWARE\Microsoft\Cryptography` value `MachineGuid`, **64-bit view** |
| 1 | `dmi_product_uuid` | `/sys/class/dmi/id/product_uuid` | `Win32_ComputerSystemProduct.UUID` |
| 2 | `dmi_board_serial` | `/sys/class/dmi/id/board_serial` | `Win32_BaseBoard.SerialNumber` |
| 3 | `system_volume_id` | filesystem UUID of the volume mounted at `/` | volume serial of `%SystemDrive%` (`Win32_LogicalDisk.VolumeSerialNumber`) |

On the Linux side the volume UUID is found by taking the `major:minor` of `/`
from field 3 of the `/proc/self/mountinfo` line whose field 5 is `/`, then
matching it against the devices under `/dev/disk/by-uuid` (compare
`stat().st_rdev` expanded the usual way). If that cannot be resolved, the
component is simply absent; it is never an error.

On Windows, read the registry from the **64-bit view** (`reg query ... /reg:64`,
or `KEY_READ | KEY_WOW64_64KEY`). A 32-bit process reading `MachineGuid` without
that flag lands in `WOW6432Node`, finds nothing, and silently loses the
strongest component.

`system_volume_id` is the weakest of the four: reformatting the system volume
replaces it. That is why the threshold below is two and not three.

## 2. Folding

For each raw value:

1. Decode as UTF-8, replacing undecodable bytes. Strip the trailing newline
   (`/etc/machine-id` ends with one).
2. Collapse every run of whitespace to a single space, trim both ends, lowercase
   with Unicode-aware lowercasing.
3. If the result is empty, or is one of the placeholders below, the component is
   **absent**: it is not hashed and does not appear in the code.

Placeholders, compared after folding, exactly:

```
""  none  unknown  not specified  not applicable  n/a  na
default string  system serial number  to be filled by o.e.m.
to be filled by oem  o.e.m.  chassis serial number  base board serial number
0  00000000-0000-0000-0000-000000000000
ffffffff-ffff-ffff-ffff-ffffffffffff  123456789
```

Lowercasing matters: a firmware UUID reported in upper case on one boot and
lower case on another must hash identically. Do not upper-case before hashing.

## 3. Hashing

```
hash(component) = SHA-256("fp1:" + name + ":" + folded_value)[0..8]
```

Eight bytes, written as 16 lowercase hex characters. The name is inside the
hash so two components that happen to hold the same value never collide. The
licence and the code carry only these hashes; a leaked licence does not leak the
buyer's serial numbers, and the code is safe to send in chat.

## 4. Encoding the code

```
"UPRO1-"  +  hex( [0x01, N] + for each present component in index order: [index, hash(8 bytes)] )
```

- `0x01` is the code format version.
- `N` is the number of components actually present, 1 to 4.
- The hex is uppercase and grouped in 8 characters (4 bytes) joined by `-`.
- Length is therefore `2 + N*9` bytes: 11 bytes (22 hex) for one component up to
  38 bytes (76 hex) for four.

Reading it back:

- ignore case, whitespace and `-` anywhere (buyers paste out of WhatsApp);
- reject a body that is not hex or has an odd number of digits;
- reject an unknown version byte, a count of 0 or above 4, a length that does not
  match the count, an index above 3, and a repeated index.

A code is a **hash set**, not an identity document. It proves nothing about who
is asking, which is why the issuer still matches it against a paid sale.

## 5. The threshold

```
required = min(2, number of components in the stored binding)
matched  = components present in both the stored binding and the current machine
           whose hashes are equal
licensed = matched >= required
```

The threshold is computed from the **stored** binding (what the licence names),
not from what the machine can read today, so a machine that loses a component
later does not silently lower its own bar. A component that cannot be read now
simply does not match.

What that buys, with four components:

| what happened | components that change | result |
| --- | --- | --- |
| reboot, OS update, driver update, RAM/GPU/disk swap | none | works |
| clean OS reinstall | `os_machine_id` | works (3 of 4 match) |
| system volume reformatted | `os_machine_id`, `system_volume_id` | works (2 of 4 match) |
| mainboard replaced | `dmi_product_uuid`, `dmi_board_serial` | refused, needs a re-issue |
| moved to another computer | all four | refused, needs a purchase |

## 6. The shared test vector

Both implementations must produce these two strings from these raw values.
`tests/test_machine.py` and `client-rust/src/machine.rs` (test
`shared_test_vector`) assert exactly this, so a drift on either side fails the
build.

Raw values:

```
os_machine_id    0123456789abcdef0123456789abcdef
dmi_product_uuid 4C4C4544-0038-3110-8043-B4C04F4A4E32
dmi_board_serial PF2XK3J7
system_volume_id 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d
```

Hashes:

```
os_machine_id    d78a77215737dce2
dmi_product_uuid 9a0b9ae267d51b56
dmi_board_serial 77eeaaa2563332e8
system_volume_id 309e35fc47f3cb28
```

All four:

```
UPRO1-010400D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E803309E-35FC47F3-CB28
```

The same machine with only the first three readable:

```
UPRO1-010300D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E8
```

## 7. What the code is not

It identifies a machine; it does not defend itself. A determined person can
patch the engine or hand it a code of their choosing, and this document does not
pretend otherwise. What it does stop is one licence file being passed around
between buyers, because the file names hashes of one machine and the engine
compares them on every start. See `machine-binding.md` for the full statement of
what is and is not enforced.
