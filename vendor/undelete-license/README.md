# undelete-license 2.1.0

Offline verification of UNDELETE PRO licence files. Ed25519, no network, no
clock assumptions beyond the licence's own dates.

**2.1.0 changes the matching rule, not the format.** The licence bytes and the
machine code are untouched, so a licence minted by 2.0.0 verifies here. What
changed is how a machine is compared: the four components count as three
hardware facts (the OS id, the mainboard, the system volume), and two facts must
match. A new mainboard or a new system volume keeps a licence working; a copy on
another computer from the same batch, whose firmware is identical, is refused
because identical firmware is one fact and not two. A wipe-and-reinstall looks
the same as that copy and needs a re-issue.

**2.0.0 is licence format v2.** A v1.0.0 build refuses a v2 licence with
`E_VERSION`, because v2 adds fields a v1 verifier does not know about:

- `machine`: the machine the licence was activated on, as component hashes.
  A licence that names a different machine is refused with `E_MACHINE`.
- `edition`: `personal` or `commercial`. Unknown editions are refused with
  `E_EDITION`.
- `terms`: the one-line terms that go with the edition.

The machine code format, the folding rules and a shared test vector that this
crate asserts are in `../docs/machine-code-spec.md` (in the repo zip).

```rust
use undelete_license::{License, MachineId};

let machine = MachineId::collect();          // this computer, hashed
let license = License::verify_file(path, &PUBLIC_KEY, Some(&machine))?;
println!("{} until {}", license.edition, license.expires_at);
```

`cargo test` runs 26 tests, including the cross-language machine-code vector and
the fixture suite in `fixtures/` (`expected.json` is the same file the Python
issuer's tests use).
