//! `jx-forensics` - command line front end for the recovery core.
//!
//! Scanning and extraction are free and always available. The paid capabilities
//! (the change journal, carving) are not in this crate: the binary calls
//! [`run_with`] with `None` and the paid binary calls it with a factory that
//! carries a verified licence. The free binary therefore contains none of that
//! code, and the flags that ask for it say so instead of pretending.
//!
//! Exit codes: 0 success, 1 error, 2 the capability is not in this build,
//! 3 the paid component refused (no licence, or the licence does not cover it).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use jx_forensics_core::pro::{
    Capability, LicenseReport, ProFactory, ProRequest, ProStage, ProStatus,
};
use jx_forensics_core::{scan_image, RecoveredRecord, ScanOptions};

#[derive(Parser, Debug)]
#[command(
    name = "jx-forensics",
    version,
    about = "Recover deleted files from an NTFS, FAT12, FAT16, FAT32 or exFAT volume, in a raw \
             image, inside a single- or multi-segment E01 or Ex01 set, or on an MBR/GPT whole-disk \
             image. Use --password-file for password-protected AD containers. Read-only."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Licence file for the paid edition. The free build contains no paid
    /// modules and says so if this is given.
    #[arg(long, global = true)]
    pub license: Option<PathBuf>,
    /// Fail when there is no usable licence, instead of doing the work this
    /// build can do without one. For scripts, which need a non-zero exit rather
    /// than a report that quietly lacks the paid capabilities.
    #[arg(long, global = true)]
    pub require_license: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Scan an image for deleted file and directory records.
    #[command(
        long_about = "Scan an image for deleted file and directory records. Extraction decodes NTFS LZNT1 streams. Use --efs-key for EFS, --replay-logfile for in-memory NTFS replay, and --partition when several volumes are readable."
    )]
    Scan {
        /// Disk image: raw (.dd/.img/.raw), an .E01 or .Ex01 container or the
        /// first segment of a set, a volume or an MBR/GPT whole disk. Never written to.
        image: PathBuf,
        /// Password for an AD-encrypted container (FTK Imager's AD encryption).
        /// Appears in this machine's process list while the scan runs; prefer
        /// --password-file.
        #[arg(long)]
        password: Option<String>,
        /// File holding the password for an AD-encrypted container, one line.
        #[arg(long, conflicts_with = "password")]
        password_file: Option<PathBuf>,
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
        /// Stream the records to `--jsonl` instead of holding them: memory stays
        /// flat as the number of records grows. Requires `--jsonl`, and the
        /// human table is replaced by a count, because the records are written
        /// as they are produced rather than kept.
        #[arg(long)]
        stream: bool,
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
        /// Private key of an EFS certificate, to decrypt encrypted files with.
        /// A PKCS#8 or PKCS#1 key, PEM or DER, or a Windows .pfx (PKCS#12),
        /// which needs `--efs-password-file`.
        #[arg(long, value_name = "FILE")]
        efs_key: Option<PathBuf>,
        /// File holding the EFS key file's passphrase, when it has one. A
        /// password on the command line would land in shell history, so this is
        /// the only way in.
        #[arg(long, value_name = "FILE", requires = "efs_key")]
        efs_password_file: Option<PathBuf>,
        /// Apply the volume's `$LogFile` before the scan, in memory: `redo`
        /// brings records forward to the state the log recorded, `undo` puts
        /// them back the way they were before the logged change. The image is
        /// never written, and a log that cannot be applied whole is refused.
        #[arg(long, value_name = "MODE", value_parser = ["redo", "undo"])]
        replay_logfile: Option<String>,
        /// Which volume of a whole-disk image to scan, 1-based as the partition
        /// table lists it. Without it, the only readable volume is scanned and an
        /// image with several is refused rather than guessed at.
        #[arg(long)]
        partition: Option<u32>,
        /// What to do when the destination file already exists: `rename`
        /// (default) writes beside it under a name built from the MFT record and
        /// sequence, `skip` leaves the existing file and reports the record as
        /// skipped, `cancel` stops the run. Overwriting is not offered.
        #[arg(long, value_name = "POLICY", default_value = "rename",
              value_parser = ["rename", "skip", "cancel"])]
        on_conflict: String,
        /// Read clusters whose allocation state is unknown ($Bitmap does not
        /// cover them). Off by default: those bytes may belong to another file.
        /// Every record that used them says so.
        #[arg(long)]
        extract_unknown: bool,
        /// Hash the source file and put its SHA-256 in the report. On by
        /// default for images up to 4 GiB; this flag forces it above that.
        #[arg(long)]
        hash_image: bool,
        /// Read a shadow copy of the volume instead of the volume as it is now:
        /// the selected snapshot supplies the volume bytes instead of the live view.
        /// Without a number, the newest copy; with one, the copy at that 1-based
        /// catalogue position. Paid edition: it needs a licence that covers it.
        #[arg(long, value_name = "N", num_args = 0..=1, default_missing_value = "0")]
        shadow: Option<u32>,
    },
    /// Print this computer's machine code: the identifier a buyer sends with
    /// their receipt so a licence file can be bound to this machine.
    MachineCode {
        /// Print a JSON object instead of the bare code.
        #[arg(long)]
        json: bool,
    },
    /// Install a licence file where this build looks for it, then say what it
    /// grants. The file is verified first and only written if it verifies: a
    /// refused licence leaves nothing behind.
    LicenseInstall {
        /// The licence file to install, usually the one the buyer was sent.
        file: PathBuf,
        /// Print a JSON object instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Print what a licence file grants, for the interface to display. Only the
    /// paid build carries a verifier; the free build says so and exits 2.
    LicenseInfo {
        /// Licence file to read. Falls back to the global --license.
        file: Option<PathBuf>,
        /// Print a JSON object instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Print what the image is, without scanning records.
    Info {
        /// Disk image: raw (.dd/.img/.raw), an .E01 or .Ex01 container, or the
        /// first segment of a set, a volume or an MBR/GPT whole disk. Never written to.
        image: PathBuf,
        /// Password for an AD-encrypted container.
        #[arg(long)]
        password: Option<String>,
        /// File holding the password for an AD-encrypted container, one line.
        #[arg(long, conflicts_with = "password")]
        password_file: Option<PathBuf>,
        /// Print the volume facts as one JSON object instead of a table.
        #[arg(long)]
        json: bool,
        /// Which volume of a whole-disk image to describe, 1-based.
        #[arg(long)]
        partition: Option<u32>,
        /// Describe a shadow copy of the volume instead of the volume as it is
        /// now. Without a number, the newest copy; with one, the copy at that
        /// 1-based catalogue position. Paid edition: needs a licence that
        /// covers it.
        #[arg(long, value_name = "N", num_args = 0..=1, default_missing_value = "0")]
        shadow: Option<u32>,
    },
}

/// Run the command line. `pro` is the paid stage's factory: `None` in the free
/// build, a licence-backed factory in the paid one.
pub fn run_with(cli: Cli, pro: Option<&dyn ProFactory>) -> ExitCode {
    match run(cli, pro) {
        Ok(code) => code,
        Err(e) => {
            if matches!(
                e.downcast_ref::<jx_forensics_core::Error>(),
                Some(jx_forensics_core::Error::NotNtfs)
            ) {
                eprintln!(
                    "error: no supported NTFS, FAT12, FAT16, FAT32 or exFAT volume was recognised"
                );
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli, pro: Option<&dyn ProFactory>) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if pro.is_none() {
        if let Some(path) = cli.license.as_ref() {
            eprintln!(
                "note: this build has no paid modules; the licence {} was not used",
                path.display()
            );
        }
    }
    match cli.command {
        Command::Scan {
            image,
            password,
            password_file,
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
            stream,
            efs_key,
            efs_password_file,
            replay_logfile,
            on_conflict,
            extract_unknown,
            hash_image,
            partition,
            shadow,
        } => {
            if let Some(dir) = &extract {
                refuse_source_volume(&image, dir)?;
            }
            let container_password = read_password(password, password_file.as_deref())?;
            let request = ProRequest {
                journal: !no_journal,
                journal_max_bytes: 64 * 1024 * 1024,
                carve: carve || carve_jsonl.is_some(),
                carve_max_bytes: carve_max_mib * 1024 * 1024,
                shadow: shadow.is_some(),
                shadow_index: shadow,
            };
            let (stage, status) = match resolve_pro(pro, &request) {
                Ok(resolved) => resolved,
                Err(Refusal::NotInBuild(message)) => {
                    eprintln!("error: {message}");
                    return Ok(ExitCode::from(2));
                }
                Err(Refusal::Denied(message)) => {
                    eprintln!("error: {message}");
                    return Ok(ExitCode::from(3));
                }
            };
            if stream && jsonl.is_none() {
                eprintln!(
                    "error: --stream needs --jsonl: the records are written as they are produced"
                );
                return Ok(ExitCode::from(2));
            }
            let extracting = extract.is_some();
            let mut opts = ScanOptions {
                include_metadata: all,
                hash_image: if hash_image { Some(true) } else { None },
                extract_dir: extract,
                min_confidence,
                skip_dirs: no_dirs,
                on_record: None,
                stream_records: false,
                pro: stage,
                pro_status: status,
                efs_key: match efs_key.as_ref() {
                    Some(path) => {
                        let password = match efs_password_file.as_ref() {
                            Some(file) => {
                                let text = std::fs::read_to_string(file).map_err(|e| {
                                    jx_forensics_core::Error::Open {
                                        path: file.display().to_string(),
                                        source: e,
                                    }
                                })?;
                                Some(text.trim_end_matches(['\r', '\n']).to_string())
                            }
                            None => None,
                        };
                        match jx_forensics_core::efs::key::EfsKey::from_file(
                            path,
                            password.as_deref(),
                        ) {
                            Ok(key) => Some(std::sync::Arc::new(key)),
                            Err(e) => {
                                eprintln!("error: {e}");
                                return Ok(ExitCode::from(1));
                            }
                        }
                    }
                    None => None,
                },
                replay: match replay_logfile.as_deref() {
                    Some("redo") => Some(jx_forensics_core::logfile::replay::ReplayMode::Redo),
                    Some("undo") => Some(jx_forensics_core::logfile::replay::ReplayMode::Undo),
                    _ => None,
                },
                ewf_password: container_password.clone(),
                partition,
                on_conflict: jx_forensics_core::ConflictPolicy::parse(&on_conflict).unwrap_or_default(),
                extract_unknown,
            };
            // In stream mode each record is written as it is produced, so the
            // sink owns the destination and nothing is held between records.
            let streamed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut stream_writer: Option<
                std::sync::Arc<std::sync::Mutex<Box<dyn std::io::Write + Send>>>,
            > = None;
            if stream {
                let target = jsonl.as_deref().unwrap_or("-").to_string();
                let writer: Box<dyn std::io::Write + Send> = if target == "-" {
                    Box::new(std::io::BufWriter::new(std::io::stdout()))
                } else {
                    Box::new(std::io::BufWriter::new(std::fs::File::create(&target)?))
                };
                let writer = std::sync::Arc::new(std::sync::Mutex::new(writer));
                let w = writer.clone();
                let c = streamed.clone();
                opts.stream_records = true;
                opts.on_record = Some(std::sync::Arc::new(move |r: &RecoveredRecord| {
                    if let Ok(line) = serde_json::to_string(r) {
                        if let Ok(mut out) = w.lock() {
                            let _ = out.write_all(line.as_bytes());
                            let _ = out.write_all(b"\n");
                        }
                        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }));
                stream_writer = Some(writer);
            }
            if progress && !stream {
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
            if let Some(writer) = stream_writer.as_ref() {
                if let Ok(mut out) = writer.lock() {
                    // The records are out; the gaps go out too, marked as gaps,
                    // so a stream consumer sees the same coverage as a report
                    // reader. They are written after the records so nothing in
                    // the record stream is out of order.
                    let gaps = jx_forensics_core::scan::unreadable_jsonl(&report.unreadable);
                    if !gaps.is_empty() {
                        let _ = out.write_all(gaps.as_bytes());
                    }
                    let _ = out.flush();
                }
            }
            let stream_count = streamed.load(std::sync::atomic::Ordering::Relaxed);
            print_volume(&report.volume);
            print_source_hash(&report);
            print_unreadable(&report.unreadable);
            print_volume_source(report.volume_source.as_ref());
            print_pro(&report.pro, report.journal.as_ref());
            print_journal(report.journal.as_ref());
            print_logfile(report.logfile.as_ref());
            print_replay(report.logreplay.as_ref());
            if stream {
                // The records went out as they were produced; there is no list
                // to print a table from, so the count stands in for it.
                println!(
                    "\n{stream_count} record(s) streamed to {} as they were produced",
                    jsonl.as_deref().unwrap_or("-")
                );
            } else {
                print_table(&report.records, extracting);
            }
            print_carved(&report);
            if let Some(target) = carve_jsonl {
                std::fs::write(&target, report.to_carved_jsonl())?;
                println!("\ncarved items written to {target}");
            }
            if !stream {
                if let Some(target) = jsonl {
                    let body = report.to_jsonl();
                    if target == "-" {
                        print!("{body}");
                    } else {
                        std::fs::write(&target, body)?;
                        println!("\nJSONL written to {target}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::MachineCode { json } => {
            let code = jx_forensics_core::machine::machine_code()?;
            if json {
                // The count is part of the answer, not decoration: a code built
                // from one readable fact is weak, and the screen has to be able
                // to say so instead of showing a full-looking code.
                let facts = jx_forensics_core::machine::components();
                println!(
                    "{}",
                    serde_json::json!({
                        "machine_code": code,
                        "components": facts.len(),
                        "components_possible": jx_forensics_core::machine::COMPONENTS.len(),
                    })
                );
            } else {
                println!("{code}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::LicenseInstall { file, json } => {
            let text = match std::fs::read_to_string(&file) {
                Ok(text) => text,
                Err(error) => {
                    let report = LicenseReport::refused(format!(
                        "cannot read the licence file {}: {error}",
                        file.display()
                    ))
                    .with_code("E_UNREADABLE");
                    print_license_report(&report, None, json)?;
                    return Ok(ExitCode::from(2));
                }
            };
            let report = match pro {
                Some(factory) => factory.license_report_for(&text),
                None => LicenseReport::not_in_this_build(),
            };
            // Verified first, written second.
            let installed = if report.is_licensed() {
                match jx_forensics_core::license_path::install(&text) {
                    Ok(path) => Some(path),
                    Err(error) => {
                        let report = LicenseReport::refused(format!(
                            "the licence verified but could not be saved: {error}"
                        ))
                        .with_code("E_UNREADABLE");
                        print_license_report(&report, None, json)?;
                        return Ok(ExitCode::from(2));
                    }
                }
            } else {
                None
            };
            print_license_report(&report, installed.as_deref(), json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::LicenseInfo { file, json } => {
            // Ask whoever carries the verifier. The free build carries none, and
            // says exactly that instead of blaming the buyer's file for a
            // feature the free edition does not have.
            let report = match (pro, file.as_ref()) {
                (Some(factory), Some(path)) => match std::fs::read_to_string(path) {
                    Ok(text) => factory.license_report_for(&text),
                    Err(error) => LicenseReport::refused(format!(
                        "cannot read the licence file {}: {error}",
                        path.display()
                    ))
                    .with_code("E_UNREADABLE"),
                },
                (Some(factory), None) => factory.license_report(),
                (None, _) => LicenseReport::not_in_this_build(),
            };
            print_license_report(&report, None, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Info {
            image,
            password,
            password_file,
            json,
            partition,
            shadow,
        } => {
            let container_password = read_password(password, password_file.as_deref())?;
            let request = ProRequest {
                journal: true,
                journal_max_bytes: 64 * 1024 * 1024,
                carve: false,
                carve_max_bytes: 0,
                shadow: shadow.is_some(),
                shadow_index: shadow,
            };
            let (stage, status) = match resolve_pro(pro, &request) {
                Ok(resolved) => resolved,
                Err(Refusal::NotInBuild(message)) => {
                    eprintln!("error: {message}");
                    return Ok(ExitCode::from(2));
                }
                Err(Refusal::Denied(message)) => {
                    eprintln!("error: {message}");
                    return Ok(ExitCode::from(3));
                }
            };
            let opts = ScanOptions {
                min_confidence: Some(2.0), // report volume facts only
                pro: stage,
                pro_status: status,
                ewf_password: container_password,
                partition,
                ..Default::default()
            };
            // A whole-disk image is listed before the volume is described: which
            // volume was read, and what else the disk holds, are facts a reader
            // needs before trusting the rest of the output.
            let table = {
                let mut img = jx_forensics_core::Image::open_with_password(
                    &image,
                    opts.ewf_password.as_deref(),
                )?;
                jx_forensics_core::partition::read_table(&mut img)?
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
                    map.insert("pro".to_string(), serde_json::to_value(&report.pro)?);
                    if let Some(source) = report.volume_source.as_ref() {
                        map.insert("volume_source".to_string(), serde_json::to_value(source)?);
                    }
                    if !table.is_empty() {
                        map.insert("partitions".to_string(), serde_json::to_value(&table)?);
                    }
                }
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                if !table.is_empty() {
                    print_partitions(&table);
                }
                print_volume(&report.volume);
                print_volume_source(report.volume_source.as_ref());
                print_pro(&report.pro, report.journal.as_ref());
                print_journal(report.journal.as_ref());
                print_logfile(report.logfile.as_ref());
                print_replay(report.logreplay.as_ref());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_partitions(table: &[jx_forensics_core::Partition]) {
    let scheme = table.first().map(|p| p.scheme).unwrap_or("mbr");
    println!(
        "partitions : {scheme}, {} entr{}",
        table.len(),
        if table.len() == 1 { "y" } else { "ies" }
    );
    for p in table {
        println!(
            "           : {} {} {} at {:#x}, {} bytes{}",
            p.index,
            p.type_id,
            p.type_name,
            p.offset,
            p.length,
            if p.label.is_empty() {
                String::new()
            } else {
                format!(" '{}'", p.label)
            }
        );
    }
    println!();
}

fn print_volume(v: &jx_forensics_core::VolumeInfo) {
    if v.partition_index > 0 {
        // The size below is the volume's, not the image file's: a whole disk is
        // bigger than the volume inside it, and "image (N bytes)" here would be
        // a claim about the wrong object.
        println!("image      : {}", v.path);
        println!(
            "partition  : {} {} at {:#x}, {} bytes",
            v.partition_scheme, v.partition_index, v.partition_offset, v.image_size
        );
    } else {
        println!("image      : {} ({} bytes)", v.path, v.image_size);
    }
    if v.mft_source == "mirror" {
        // The table's own first record would not read, so this scan is running
        // on $MFTMirr's copy of it. A person has to know that before trusting
        // the record count.
        println!("$MFT       : record 0 came from $MFTMirr; the table's own copy would not read");
    }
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

/// Ask the paid component for a stage, or explain why there is none.
enum Refusal {
    /// The code is not in this executable.
    NotInBuild(String),
    /// The code is here and refused: no licence, or the licence does not cover it.
    Denied(String),
}

/// Print a licence report, with this computer's machine code beside it: the two
/// go on one screen, because the code is what a licence is made for.
fn print_license_report(
    report: &LicenseReport,
    installed: Option<&std::path::Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let machine_code = jx_forensics_core::machine::machine_code().ok();
    if json {
        let mut body = serde_json::to_value(report)?;
        if let Some(map) = body.as_object_mut() {
            map.insert("machine_code".to_string(), serde_json::json!(machine_code));
            if let Some(path) = installed {
                map.insert(
                    "installed_at".to_string(),
                    serde_json::json!(path.display().to_string()),
                );
            }
        }
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    println!("state      : {}", report.state);
    println!(
        "verifier   : {}",
        if report.verifier {
            "yes"
        } else {
            "no (free edition)"
        }
    );
    if let Some(edition) = report.edition.as_ref() {
        println!("edition    : {edition}");
    }
    if let Some(terms) = report.terms.as_ref() {
        println!("terms      : {terms}");
    }
    if let Some(id) = report.license_id.as_ref() {
        println!("licence    : {id}");
    }
    if !report.features.is_empty() {
        println!("features   : {}", report.features.join(", "));
    }
    if let Some(code) = machine_code.as_ref() {
        println!("machine    : {code}");
    }
    if let Some(path) = installed {
        println!("installed  : {}", path.display());
    }
    if let Some(message) = report.message.as_ref() {
        println!("{message}");
    }
    Ok(())
}

fn resolve_pro(
    pro: Option<&dyn ProFactory>,
    request: &ProRequest,
) -> Result<(Option<Arc<dyn ProStage>>, ProStatus), Refusal> {
    let Some(factory) = pro else {
        if request.carve {
            return Err(Refusal::NotInBuild(
                "carving is not in this build: the carver is part of the paid edition".to_string(),
            ));
        }
        if request.shadow {
            return Err(Refusal::NotInBuild(
                "reading a shadow copy is not in this build: the shadow copy reader is part of \
                 the paid edition"
                    .to_string(),
            ));
        }
        return Ok((None, ProStatus::not_in_this_build()));
    };
    match factory.build(request) {
        Ok(stage) => {
            let status = stage.status();
            Ok((Some(stage), status))
        }
        Err(refusal) => {
            if request.carve || request.shadow {
                // An explicit request for paid work fails loudly rather than
                // returning a scan that silently lacks what was asked for.
                Err(Refusal::Denied(refusal.message))
            } else {
                // The journal is on by default; without a licence the scan
                // still runs, and the report says why the section is empty.
                Ok((None, ProStatus::unavailable(refusal.message)))
            }
        }
    }
}

/// Say what the paid stage did, or why it could not: one line per capability,
/// always present, so an empty section is never mistaken for "nothing there".
/// Say where the bytes came from when it was not the image itself.
///
/// A snapshot is a different volume from the one on the disk: the records below
/// it are the state of the volume when the copy was taken, not the state now.
/// That has to be on the report, or a reader will read yesterday's records as
/// today's.
fn print_volume_source(source: Option<&jx_forensics_core::pro::SubstitutedVolume>) {
    let Some(source) = source else { return };
    let mut line = format!("volume from : {}", source.kind);
    if let Some(index) = source.index {
        line.push_str(&format!(" {index}"));
    }
    if let Some(created) = source.created.as_ref() {
        line.push_str(&format!(", taken {created}"));
    }
    if let Some(identifier) = source.identifier.as_ref() {
        line.push_str(&format!(" ({identifier})"));
    }
    println!("{line}");
    for note in &source.notes {
        println!("            : {note}");
    }
}

fn print_pro(pro: &ProStatus, journal: Option<&jx_forensics_core::report::JournalSummary>) {
    let say = |label: &str, cap: &Capability| {
        println!(
            "{label:<11}: unavailable - {}",
            cap.reason.as_deref().unwrap_or("no reason given")
        );
    };
    if !pro.journal.available {
        say("$UsnJrnl", &pro.journal);
    } else if journal.is_none() {
        println!("$UsnJrnl   : none on this volume (no change journal to read)");
    }
    if !pro.carve.available {
        say("carve", &pro.carve);
    }
    if !pro.vss.available {
        say("shadow copy", &pro.vss);
    }
    println!();
}

fn print_replay(r: Option<&jx_forensics_core::logfile::replay::ReplaySummary>) {
    let Some(r) = r else { return };
    if let Some(reason) = &r.refused {
        println!("replay     : refused - {reason}");
        return;
    }
    let mode = r.mode.as_deref().unwrap_or("?");
    println!(
        "replay     : {mode}, {} change(s) to {} record(s) in memory, {} $MFT record(s) in the log",
        r.applied, r.mft_records_touched, r.mft_records
    );
    for note in &r.notes {
        println!("           : {note}");
    }
}

fn print_logfile(l: Option<&jx_forensics_core::logfile::LogFileSummary>) {
    let Some(l) = l else { return };
    match &l.note {
        Some(note) => println!("$LogFile   : {note}"),
        None => {
            let span = match (l.first_lsn, l.last_lsn) {
                (Some(a), Some(b)) => format!("LSN {a:#x} .. {b:#x}"),
                _ => "no LSN decoded".to_string(),
            };
            println!(
                "$LogFile   : {} page(s) of {} B, {} log record(s), {}{}",
                l.pages,
                l.page_size,
                l.records,
                span,
                if l.pages_rejected > 0 || l.records_rejected > 0 {
                    format!(
                        " ({} page(s), {} record(s) rejected)",
                        l.pages_rejected, l.records_rejected
                    )
                } else {
                    String::new()
                }
            );
            let mut facts = Vec::new();
            if let Some(version) = &l.version {
                facts.push(format!("version {version}"));
            }
            if let Some(lsn) = l.current_lsn {
                facts.push(format!("next write at LSN {lsn:#x}"));
            }
            if !l.clients.is_empty() {
                facts.push(format!("clients {}", l.clients.join(", ")));
            }
            if !facts.is_empty() {
                println!("           : {}", facts.join(", "));
            }
        }
    }
}

fn print_journal(j: Option<&jx_forensics_core::report::JournalSummary>) {
    if let Some(j) = j {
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
}

/// The fingerprint of the file this report came from, or why there is none.
fn print_source_hash(report: &jx_forensics_core::ScanReport) {
    match (report.source_sha256.as_ref(), report.source_hash_skipped.as_ref()) {
        (Some(digest), _) => println!("source     : sha256 {digest}"),
        (None, Some(reason)) => println!("source     : not hashed - {reason}"),
        (None, None) => {}
    }
}

/// The records the image would not give back.
///
/// Printed next to the volume, before any record: a scan that silently covered
/// less than the table names is the failure this exists to prevent, so the gap
/// is stated where a person reads the scan, not only in the JSON.
fn print_unreadable(list: &[jx_forensics_core::scan::UnreadableRecord]) {
    if list.is_empty() {
        return;
    }
    println!(
        "unreadable : {} MFT record(s) the image would not return",
        list.len()
    );
    for u in list.iter().take(10) {
        println!("             #{:<8} {}", u.mft_record, u.error);
    }
    if list.len() > 10 {
        println!("             ... and {} more", list.len() - 10);
    }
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
    let unfinished = summary
        .found
        .saturating_sub(summary.complete + summary.stitched);
    println!(
        "           : {} signature(s): {} whole, {} joined across a gap, {} unfinished; \
         no name, owner or date exists for these",
        summary.found, summary.complete, summary.stitched, unfinished
    );
    if summary.stitched > 0 {
        println!(
            "           : a joined item's data was not contiguous in free space: its bytes are \
             the free runs on each side of a gap, joined in disk order, and another file's data \
             sits between them. Whether anything of it was lost cannot be told from free space."
        );
    }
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
            if item.stitched_gaps > 0 {
                "stitched"
            } else if item.complete {
                "complete"
            } else {
                "unfinished"
            },
            hash
        );
    }
}

fn short_state(s: jx_forensics_core::RecoveryState) -> &'static str {
    use jx_forensics_core::RecoveryState::*;
    match s {
        Intact => "free",
        Partial => "partial",
        Overwritten => "overwritten",
        Resident => "resident",
        Refused => "refused",
        NoData => "no data",
        Unknown => "unknown",
        Directory => "dir",
    }
}

fn print_table(records: &[RecoveredRecord], extracting: bool) {
    println!(
        "{:>5} {:>4} {:<3} {:<26} {:>10} {:<18} {:>5} {:<11}  path",
        "MFT", "seq", "ty", "name", "size", "runs", "conf", "state"
    );
    println!("{}", "-".repeat(96));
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
            "{:>5} {:>4} {:<3} {:<26} {:>10} {:<18} {:>5.2} {:<11}  {}",
            r.mft_record,
            r.sequence,
            r.kind.to_string(),
            name,
            r.size,
            runs,
            r.confidence,
            short_state(r.state),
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
    println!(
        "conf scores the rebuilt path, not the data; the state column says whether the bytes are still there"
    );
    if extracting {
        // What was asked for and what happened are two different things, and the
        // table alone never said which files were left behind or why.
        let written = records.iter().filter(|r| r.extracted.is_some()).count();
        let skipped: Vec<&RecoveredRecord> = records
            .iter()
            .filter(|r| r.kind == jx_forensics_core::RecordKind::File && r.extracted.is_none())
            .collect();
        for r in &skipped {
            println!("not written  {}  {}", r.path, r.verdict);
        }
        println!(
            "extraction: {written} file(s) written, {} not written",
            skipped.len()
        );
    }
}

/// Extraction must never land on the volume being recovered.
/// The password an AD-encrypted container needs, from the flag or from the file
/// the flag names. A password file is read as text and its first line is the
/// password, so a trailing newline from an editor is not part of it.
fn read_password(
    value: Option<String>,
    file: Option<&Path>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read the password file {}: {e}", path.display()))?;
        let line = text.lines().next().unwrap_or("").to_string();
        if line.is_empty() {
            return Err(format!(
                "the password file {} is empty: an AD-encrypted container needs the password it \
                 was encrypted with",
                path.display()
            )
            .into());
        }
        return Ok(Some(line));
    }
    Ok(value)
}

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
