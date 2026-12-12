//! `jx-forensics` - command line front end for the recovery core.
//!
//! Scanning and extraction are free and always available. Commands that belong
//! to the paid edition sit inside marked blocks: the public source release is
//! this file with those blocks removed, which is why the free code path never
//! references the licensing crate.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use jx_forensics_core::{scan_image, RecoveredRecord, ScanOptions};

#[derive(Parser, Debug)]
#[command(
    name = "jx-forensics",
    version,
    about = "Recover deleted files from an NTFS image. Read-only, image-first."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Scan an image for deleted MFT records.
    Scan {
        /// Raw NTFS image (.dd/.img). Never written to.
        image: PathBuf,
        /// Write the JSONL result stream here, or `-` for stdout.
        #[arg(long)]
        jsonl: Option<String>,
        /// Extract recoverable content into this directory.
        #[arg(long)]
        extract: Option<PathBuf>,
        /// Drop records below this confidence (0.0 - 1.0).
        #[arg(long)]
        min_confidence: Option<f64>,
        /// Leave deleted directory records out of the result.
        #[arg(long)]
        no_dirs: bool,
        /// Include NTFS metadata records 0..24.
        #[arg(long)]
        all: bool,
        /// Emit one `@record {...}` JSON line on stderr per finished record.
        #[arg(long)]
        progress: bool,
        /// Ignore the change journal ($UsnJrnl:$J), even when the volume has one.
        #[arg(long)]
        no_journal: bool,
        /// Carve files out of free space: find signatures where no record is
        /// left to name the file. Reports what it found and what it covered.
        #[arg(long)]
        carve: bool,
        /// Cap on how much free space the carve pass reads, in MiB.
        #[arg(long, default_value_t = 256)]
        carve_max_mib: u64,
        /// Write the carved items here as their own JSONL stream.
        #[arg(long)]
        carve_jsonl: Option<String>,
    },
    /// Print what the image is, without scanning records.
    Info {
        /// Raw NTFS image (.dd/.img). Never written to.
        image: PathBuf,
        /// Print the volume facts as one JSON object instead of a table.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Scan {
            image,
            jsonl,
            extract,
            min_confidence,
            no_dirs,
            all,
            progress,
            no_journal,
            carve,
            carve_max_mib,
            carve_jsonl,
        } => {
            if let Some(dir) = &extract {
                refuse_source_volume(&image, dir)?;
            }
            let mut opts = ScanOptions {
                include_metadata: all,
                extract_dir: extract,
                min_confidence,
                skip_dirs: no_dirs,
                on_record: None,
                use_journal: !no_journal,
                carve,
                carve_max_bytes: carve_max_mib * 1024 * 1024,
                ..Default::default()
            };
            if progress {
                // One line per finished record, on stderr, so a caller can show
                // work as it happens instead of parsing the human table.
                opts.on_record = Some(std::sync::Arc::new(|r: &RecoveredRecord| {
                    if let Ok(line) = serde_json::to_string(r) {
                        let mut err = std::io::stderr();
                        let _ = writeln!(err, "@record {line}");
                        let _ = err.flush();
                    }
                }));
            }
            let report = scan_image(&image, &opts)?;
            print_volume(&report.volume);
            print_journal(report.journal.as_ref());
            print_table(&report.records);
            print_carved(&report);
            if let Some(target) = carve_jsonl {
                std::fs::write(&target, report.to_carved_jsonl())?;
                println!("\ncarved items written to {target}");
            }
            if let Some(target) = jsonl {
                let body = report.to_jsonl();
                if target == "-" {
                    print!("{body}");
                } else {
                    std::fs::write(&target, body)?;
                    println!("\nJSONL written to {target}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Info { image, json } => {
            let opts = ScanOptions {
                min_confidence: Some(2.0), // report volume facts only
                ..Default::default()
            };
            let report = scan_image(&image, &opts)?;
            if json {
                // The geometry the interface needs to draw an image map and a
                // sector range: cluster size, sector size, volume extent, and
                // whether the volume carries a change journal to read.
                // The volume object stays the top level document, so a consumer
                // that only knows the volume keeps working; the journal is one
                // more key inside it.
                let mut body = serde_json::to_value(&report.volume)?;
                if let Some(map) = body.as_object_mut() {
                    map.insert(
                        "journal".to_string(),
                        serde_json::to_value(&report.journal)?,
                    );
                }
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                print_volume(&report.volume);
                print_journal(report.journal.as_ref());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_volume(v: &jx_forensics_core::VolumeInfo) {
    println!("image      : {} ({} bytes)", v.path, v.image_size);
    println!(
        "volume     : {} B/sector, {} B/cluster, {} clusters, serial {:016x}",
        v.bytes_per_sector, v.cluster_size, v.cluster_count, v.volume_serial
    );
    println!(
        "$MFT       : lcn {}, {} records x {} B, {} run(s)",
        v.mft_lcn, v.mft_records, v.mft_record_size, v.mft_runs
    );
    match v.clusters_allocated {
        Some(n) => println!("$Bitmap    : {n} clusters in use"),
        None => println!("$Bitmap    : unreadable"),
    }
    println!();
}

fn print_journal(j: Option<&jx_forensics_core::report::JournalSummary>) {
    match j {
        Some(j) => {
            println!(
                "$UsnJrnl   : record {}, {} change record(s), {} of {} bytes read{}",
                j.record_in_mft,
                j.records,
                j.bytes_read,
                j.stream_size,
                if j.capped { " (capped)" } else { "" }
            );
            println!(
                "           : {} deletion(s), USN {} .. {}",
                j.deletions,
                j.first_usn.unwrap_or(0),
                j.last_usn.unwrap_or(0)
            );
            if let (Some(a), Some(b)) = (&j.first_time, &j.last_time) {
                println!("           : window {a} .. {b}");
            }
        }
        None => println!("$UsnJrnl   : none on this volume (no change journal to read)"),
    }
    println!();
}

fn print_carved(report: &jx_forensics_core::ScanReport) {
    let Some(summary) = report.carve.as_ref() else {
        return;
    };
    println!();
    println!(
        "carve      : {} of {} free bytes read across {} free run(s){}",
        summary.bytes_scanned,
        summary.free_bytes,
        summary.runs_scanned,
        if summary.capped { " (capped)" } else { "" }
    );
    println!(
        "           : {} signature(s), {} with an end marker; no name, owner or date exists for these",
        summary.found, summary.complete
    );
    if report.carved.is_empty() {
        return;
    }
    println!();
    println!(
        "{:>14} {:<7} {:>10} {:<9} sha256",
        "offset", "kind", "size", "state"
    );
    println!("{}", "-".repeat(72));
    for item in &report.carved {
        let hash = item
            .sha256
            .as_ref()
            .map(|h| h.chars().take(16).collect::<String>())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:>14} {:<7} {:>10} {:<9} {}",
            format!("0x{:x}", item.offset),
            item.kind,
            item.size,
            if item.complete {
                "complete"
            } else {
                "unfinished"
            },
            hash
        );
    }
}

fn print_table(records: &[RecoveredRecord]) {
    println!(
        "{:>5} {:>4} {:<3} {:<26} {:>10} {:<18} {:>5}  path",
        "MFT", "seq", "ty", "name", "size", "runs", "conf"
    );
    println!("{}", "-".repeat(83));
    for r in records {
        let runs = if r.data_runs.is_empty() {
            "-".to_string()
        } else {
            r.data_runs
                .iter()
                .map(|(lcn, c)| match lcn {
                    Some(l) => format!("{l}+{c}"),
                    None => format!("S+{c}"),
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        let name: String = if r.name.chars().count() > 26 {
            r.name.chars().take(23).collect::<String>() + "..."
        } else {
            r.name.clone()
        };
        println!(
            "{:>5} {:>4} {:<3} {:<26} {:>10} {:<18} {:>5.2}  {}",
            r.mft_record,
            r.sequence,
            r.kind.to_string(),
            name,
            r.size,
            runs,
            r.confidence,
            r.path
        );
    }
    let files = records
        .iter()
        .filter(|r| r.kind == jx_forensics_core::RecordKind::File)
        .count();
    let dirs = records.len() - files;
    println!(
        "\n{} deleted record(s): {} file(s), {} director{}",
        records.len(),
        files,
        dirs,
        if dirs == 1 { "y" } else { "ies" }
    );
}

/// Extraction must never land on the volume being recovered.
fn refuse_source_volume(image: &Path, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let canon_img = image.canonicalize().unwrap_or_else(|_| image.to_path_buf());
    let canon_out = out.canonicalize().unwrap_or_else(|_| out.to_path_buf());
    if canon_out == canon_img || canon_out.starts_with(&canon_img) {
        return Err("refusing to extract into the image path itself".into());
    }
    Ok(())
}

#[allow(dead_code)]
fn print_stdout(s: &str) {
    let mut out = std::io::stdout();
    let _ = out.write_all(s.as_bytes());
}
