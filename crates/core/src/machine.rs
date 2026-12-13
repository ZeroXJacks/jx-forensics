//! This computer's machine code.
//!
//! The computation lives in the licensing crate, not here: `undelete-license`
//! is the code the issuer runs, and `docs/machine-code-spec.md` is the wire
//! contract both sides are pinned to by a shared test vector. The engine keeps
//! no second implementation, because a second implementation is a second thing
//! that can disagree with the one that mints licences.
//!
//! What the code is: per-component hashes of the stable identifiers this
//! machine offers, folded and encoded as `UPRO1-...`. What it is not: a secret,
//! and not an identity document. The raw values never leave this module, only
//! eight-byte digests, so a code is safe to paste into a chat.

use undelete_license::machine::{Components, MachineError};

/// The prefix on every code, and the component names in their fixed order.
pub use undelete_license::machine::{CODE_PREFIX as PREFIX, COMPONENTS};

/// A machine code that could not be built or read.
#[derive(Debug, thiserror::Error)]
pub enum MachineCodeError {
    #[error("{0}")]
    Machine(#[from] MachineError),
}

/// The component hashes of this computer, exactly as the issuer will see them.
pub fn components() -> Components {
    Components::collect()
}

/// This computer's machine code.
pub fn machine_code() -> Result<String, MachineCodeError> {
    Ok(components().code()?)
}

/// Read a code back into its component hashes. Case, whitespace and dashes are
/// ignored, because buyers paste these out of a chat window.
pub fn parse_code(text: &str) -> Result<Components, MachineCodeError> {
    Ok(Components::parse_code(text)?)
}

/// The code for raw identifier values, folded and hashed the way the issuer
/// folds and hashes them. For tests, and for showing a buyer what a code would
/// look like; never a step in verifying a licence.
pub fn code_from_raw<'a, I>(pairs: I) -> Result<String, MachineCodeError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    Ok(Components::from_raw(pairs).code()?)
}
