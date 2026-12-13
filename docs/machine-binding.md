# Machine binding: what it is, what it stops, what it does not

The paid edition is licensed per machine. A licence file names the computer it
was activated on, and the build refuses a licence minted for a different one.
Copying the file to a second computer does not work.

This document says exactly how that identity is built, why it survives ordinary
use, how a legitimate buyer recovers when their machine changes, and what a
determined attacker still gets. It is written to be believed, not to sell.

## What the identity is built from

Three identifiers, all of them per machine, none of them per user:

| component | Linux | Windows | why it is here |
| --- | --- | --- | --- |
| `os_machine_id` | `/etc/machine-id` (fallback `/var/lib/dbus/machine-id`) | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | survives reboots, driver and OS updates, disk replacement, RAM/GPU/network changes |
| `dmi_product_uuid` | `/sys/class/dmi/id/product_uuid` | `Win32_ComputerSystemProduct.UUID` | firmware value: survives an OS reinstall, changes only if the board or firmware is replaced |
| `dmi_board_serial` | `/sys/class/dmi/id/board_serial` | `Win32_BaseBoard.SerialNumber` | firmware value: same properties, different failure mode |

Each value is folded to lower case with collapsed whitespace, and values that
mean "the vendor did not bother" are dropped rather than treated as identity:
`To be filled by O.E.M.`, `Default string`, `Not specified`, `None`,
all-zero UUIDs, empty strings.

Each remaining value is hashed: `SHA-256("fp1:" + component + ":" + value)`,
truncated to 8 bytes. **The licence carries those hashes, never the
identifiers.** A licence that leaks does not leak the buyer's serial numbers,
and the machine code the buyer sends to the seller is the same hashes in a
pasteable form, so it is safe to send over chat.

## The threshold, and what survives

The four components are counted as three hardware facts, not four votes: the OS
id, the mainboard (product UUID and board serial together), and the system
volume. Two facts must match, or all of them when fewer were recorded. Counting
the firmware pair as one fact matters: two machines from the same batch ship
identical SMBIOS values, and treating the pair as two would let a copied licence
pass on the firmware alone.

| what happened to the machine | facts that change | result |
| --- | --- | --- |
| reboot, OS update, driver update | none | works |
| RAM, GPU, network card, battery | none | works |
| disk replaced or cloned to a bigger disk | none | works |
| **clean OS reinstall, system volume kept** | the OS fact | **works** (2 of 3) |
| **system volume reformatted, OS kept** | the volume fact | **works** (2 of 3) |
| **mainboard replaced** | the mainboard fact | **works** (2 of 3) |
| **wipe-and-reinstall** | the OS fact and the volume fact | refused, needs a re-issue |
| copied to a batch sibling with the same firmware | the OS fact and the volume fact | refused |
| moved to a different computer | all three | refused, needs a purchase |

A wipe-and-reinstall is indistinguishable from a copied licence, so it costs the
buyer their one machine change per 90 days. The alternative is letting a copy
from the same batch through, which is worse.

A machine that exposes only two components (some Linux systems make the board
serial root-only) binds on two, which means an OS reinstall on such a machine
needs a re-issue. The app shows how many components it read, so support can see
which case they are in.

## The machine code

```
UPRO1-01030098-692EBC06-D5B16D01-E806271E-E23163EA-024AAAD0-3521371C-DA
```

`UPRO1` is a format prefix. What follows is hex: a version byte, a component
count, then one byte of component index and eight bytes of hash per component,
in a fixed component order. Parsing is tolerant of case, spaces and line breaks,
because a buyer will paste it out of WhatsApp. It carries no raw identifier.

The exact byte layout, the folding rules, the placeholder list and a shared test
vector are in [machine-code-spec.md](machine-code-spec.md). That document is the
contract the app's engine implements; this one is the reasoning behind it.

The app prints it on the Licence screen; `python3 -m licensing.machine` prints
the same thing from a shell, and the reference client prints it with
`--print-machine`.

## The flow: the key never leaves his machine

Activation is offline-first and the signing key is never on a host anyone rents:

1. The buyer pastes the Gumroad key into the app. The app shows the machine code
   and sends both to the seller (or, if the seller chooses to host later, to the
   licence server, which is a convenience and not the default).
2. The seller runs, on his own computer:

   ```
   python3 -m licensing.admin issue-offline \
     --gumroad-key A1B2C3D4-E5F60718-9ABCDEF0-1234ABCD \
     --product-id <the product id from Gumroad> \
     --machine UPRO1-01030098-... \
     --out buyer.license
   ```

   That command asks Gumroad whether the key is real and unrefunded, records the
   sale in a local SQLite file, signs the licence with the local key, and writes
   `buyer.license`. The private key never leaves that machine and no server of
   ours is involved.
3. The seller sends `buyer.license` back. The app imports it and verifies it
   offline: signature against the embedded public key, then the machine binding.

If Gumroad cannot be reached, the seller can still issue from the sale in his
Gumroad dashboard:

```
python3 -m licensing.admin issue-offline --manual-sale-id <sale id> \
  --manual-email <buyer address> --machine UPRO1-... --out buyer.license
```

The hosted path still exists in `licensing/server.py` for later, and it enforces
the same rule: `/activate` refuses a request with no machine code (400
`machine_required`), so it cannot be used to mint an unbound licence.

## One purchase, several machines

Licences are per machine. The same Gumroad key activated on a second computer
mints a second licence, and the same machine asking again gets the same licence
back. That is deliberate: it makes a hardware change a one-command re-issue
instead of a support incident, and it makes sharing visible:

```
python3 -m licensing.admin machines --sale <sale id>
```

lists every machine that order has been activated on. A refund revokes all of
them at once.

**Enforced since 13 December 2026 (his decision):** a licence covers **2
machines** (a workstation and a laptop is the normal case), with **one machine
replacement per licence per 90 days**, and **no extra seats sold separately**.

What the code does now:

- a third machine is refused with `seat_limit`, and the message says the limit is
  2 and that a replacement moves one of them;
- a replacement retires a machine's licence and gives its seat to the new one,
  and refuses with `replacement_used` plus the date of the next window if one was
  already used in the last 90 days. The buyer names the machine to give up
  (`"replace_machine"` on `/activate`, or `--replace` for the oldest on the
  command line), which is what the app's Licence screen does;
- the machine that gave up its seat is told `machine_retired` if it asks again;
- a revoked licence frees its seat, and re-activating the same machine returns
  the same licence rather than spending a seat.

One reading is worth stating: "per seat per 90 days" is implemented as **one
replacement per licence per 90 days**, because a seat is a machine and the code
has no separate seat identity to count against. If it should be one replacement
per machine, that is a small change and a decision, not a format change.

## What this stops, and what it does not

Stops:

* copying the licence file to another computer, which is the way most paid
  software leaks between friends;
* one buyer's licence working for a group;
* a buyer quietly reusing a licence after a refund, once the machine is known
  (revocation reaches the machine that asks again).

Does not stop:

* **patching the binary.** Anyone who can read assembly can find the check and
  remove it. The check exists in more than one place and the binary is built
  stripped with LTO, which costs an attacker hours, not immunity. No claim is
  made that this cannot be cracked, because it can.
* **a machine the attacker controls.** The identity comes from the machine the
  build is running on. Someone running the app in a VM can edit the values it
  reads, or clone a VM image: two clones of one image share the same
  `machine-id` and the same SMBIOS UUID, so they look like one machine. Binding
  raises the effort for an ordinary buyer; it is not a defence against someone
  who is willing to run a patched VM.
* **sharing a whole machine**, or a remote desktop to it. Nothing short of
  online checks would, and online checks are what this design deliberately
  avoids.
* **a licence file leaking with its machine code.** Whoever holds both can run
  it on a machine that reports those values. That is why the licence carries
  hashes, not serial numbers, and why the seller can see how many machines one
  sale has touched.

## The buyer's own machine change

A buyer who replaces a laptop does not need the seller. The app's Licence screen
lists the machines on the licence (`POST /seats`), lets them pick the one they
are leaving, warns that the change is used up for 90 days, and confirms
(`POST /activate` with `replace_machine`). The reference implementation of that
flow is in `client-python/undelete_license.py` (`--seats`, `--move-machine`), the
screen spec is `docs/app-replacement-screen.md`, and the recorded run is
`demo/replacement-transcript.txt`.

## Recovery, and what it costs him

* OS reinstall that keeps the system volume: nothing. The licence keeps working
  (2 of 3 facts). A wipe-and-reinstall needs a re-issue, which is what the one
  change per 90 days is for.
* A new computer: the buyer sends the new machine code, he runs `issue-offline`
  again, and sends the new file. One command, no data needed from us.
* Mainboard replacement: nothing at all, the licence keeps working (2 of 3
  facts).
* A buyer who has already used up what he considers reasonable re-issues: his
  policy. The store shows the history per sale, so the decision is made on
  facts.

The trade is honest: this converts a fraction of hardware changes into a support
message, in exchange for a licence that cannot simply be copied. If he later
decides that is not worth it, the threshold is one number in the payload and one
line in the client.

## Where it lives

| piece | file |
| --- | --- |
| identity, hashing, machine code (Python) | `licensing/machine.py` |
| the same, in the Rust client | `client-rust/src/machine.rs` |
| the same, in the standalone reference client | `client-python/undelete_license.py` |
| payload field and verification | `licensing/licensefmt.py`, `client-rust/src/lib.rs` |
| issuing | `licensing/service.py`, `licensing/admin.py` (`issue-offline`) |
| the recorded run | `demo/machine_demo.sh` → `demo/machine-transcript.txt` |

The fixtures assert that the Python and Rust sides produce byte-identical
machine codes for the same identifiers, so a drift between them is a test
failure rather than a support ticket.
