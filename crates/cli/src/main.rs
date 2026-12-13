//! Free build entry point: no paid stage, so the binary contains none of it.

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = undelete_cli::Cli::parse();
    if cli.require_license {
        // The free build has no licensing at all, so there is nothing to
        // satisfy: a script that demands a licence is asking for the paid
        // edition and has the wrong binary.
        eprintln!(
            "error: --require-license was given, but this is the free edition: it has no \
             licensing, needs no licence, and contains none of the paid capabilities. Use the \
             paid build for this command."
        );
        return ExitCode::from(3);
    }
    undelete_cli::run_with(cli, None)
}
