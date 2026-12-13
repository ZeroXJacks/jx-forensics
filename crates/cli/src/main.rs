//! Free build entry point: no paid stage, so the binary contains none of it.

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    undelete_cli::run_with(undelete_cli::Cli::parse(), None)
}
