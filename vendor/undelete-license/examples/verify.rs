//! Command line verifier.
//!
//!     cargo run --example verify -- <license file> [now_unix] [app_major] [--machine CODE]
//!     cargo run --example verify -- --print-machine
//!
//! By default the license is checked against this computer, the way the paid
//! build checks it. `--machine CODE` checks a specific machine code, and
//! `--any-machine` checks only the signature (for inspecting a file that was
//! minted for someone else).

use std::process::ExitCode;

use undelete_license::machine::Components;
use undelete_license::Keyring;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut path: Option<String> = None;
    let mut numbers: Vec<u64> = Vec::new();
    let mut machine_code: Option<String> = None;
    let mut any_machine = false;
    let mut print_machine = false;

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--machine" => {
                index += 1;
                machine_code = args.get(index).cloned();
            }
            "--any-machine" => any_machine = true,
            "--print-machine" => print_machine = true,
            other => {
                if let Ok(value) = other.parse::<u64>() {
                    numbers.push(value);
                } else {
                    path = Some(other.to_string());
                }
            }
        }
        index += 1;
    }

    if print_machine {
        let components = Components::collect();
        match components.code() {
            Ok(code) => {
                println!("{code}");
                println!("   {} of 3 components readable", components.len());
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                println!("DENIED E_MACHINE {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(path) = path else {
        eprintln!(
            "usage: verify <license file> [now_unix] [app_major] [--machine CODE] [--any-machine]"
        );
        return ExitCode::from(2);
    };
    let now: u64 = numbers.first().copied().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before 1970")
            .as_secs()
    });
    let app_major: u32 = numbers.get(1).copied().unwrap_or(1) as u32;

    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            println!("DENIED E_CONTAINER cannot read {path}: {error}");
            return ExitCode::FAILURE;
        }
    };

    let this_machine = if any_machine {
        None
    } else {
        Some(match machine_code {
            Some(code) => match Components::parse_code(&code) {
                Ok(components) => components,
                Err(error) => {
                    println!("DENIED E_MACHINE {error}");
                    return ExitCode::FAILURE;
                }
            },
            None => Components::collect(),
        })
    };

    match undelete_license::verify_license_with(
        &text,
        &Keyring::embedded(),
        now,
        app_major,
        None,
        this_machine.as_ref(),
    ) {
        Ok(license) => {
            let expiry = match license.expires_at {
                Some(value) => value.to_string(),
                None => "never".to_string(),
            };
            println!("OK license {}", license.license_id);
            println!(
                "   edition {}  expires {}  covers major <= {}",
                license.edition, expiry, license.max_major_version
            );
            println!("   features {}", license.features.join(", "));
            if this_machine.is_some() {
                println!(
                    "   machine  {} components, {} must match: MATCH",
                    license.machine.len(),
                    license.machine_threshold
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("DENIED {error}");
            ExitCode::FAILURE
        }
    }
}
