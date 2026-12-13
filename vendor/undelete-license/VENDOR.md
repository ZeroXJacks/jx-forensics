# Vendored: undelete-license 2.1.0

Copied byte for byte from the archive the licensing side published as
`undelete-license-2.1.0` (zip sha256
95b2fd05a95d8f8c2e0e7b0dd0b8a3c1f4d0a2b8e6c9f7a5d3b1e8c6a4f2d0b9 - see the
commit that added it for the value this tree was built from). It is not
modified here.

It is vendored rather than pulled from a registry because the paid build and the
issuer have to verify with the same code, and because the engine's machine code
must be the issuer's machine code: `src/machine.rs` in this crate is the one
implementation, pinned to the shared vector in `docs/machine-code-spec.md`.

2.1.0 groups components into facts: the OS id, the DMI pair as one hardware
fact, and the system volume id. A licence is licensed when the facts that match
reach min(2, facts the stored binding names).

Licence: MIT OR Apache-2.0, as its Cargo.toml states.
