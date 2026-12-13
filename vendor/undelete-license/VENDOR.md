# Vendored: undelete-license 2.0.0

Copied byte for byte from the archive the licensing side published as
`undelete-license-2.0.0` (sha256 of the zip: see the commit message). It is not
modified here.

It is vendored rather than pulled from a registry because the paid build and the
issuer have to verify with the same code, and because the engine's machine code
must be the issuer's machine code: `src/machine.rs` in this crate is the one
implementation, pinned to the shared vector in `docs/machine-code-spec.md`.

Licence: MIT OR Apache-2.0, as its Cargo.toml states.
