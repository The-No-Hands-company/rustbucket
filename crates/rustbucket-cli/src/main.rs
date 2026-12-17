use anyhow::Result;
use clap::{Parser, Subcommand};
use rustbucket_core::{
    CreateOptions, EntryKind, ExtractOptions, RustBucket, compute_file_hashes, join_files,
    run_benchmark, secure_wipe, split_file,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "rb",
    version,
    about = "RustBucket — fast, extensible archive manager in Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List entries inside an archive
    List {
        archive: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Show archive summary metadata
    Info {
        archive: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Extract an archive to a destination directory
    Extract {
        archive: PathBuf,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        #[arg(long)]
        no_overwrite: bool,
        #[arg(short, long)]
        password: Option<String>,
        /// Only extract specific entry paths or folder prefixes
        #[arg(short, long = "entry")]
        entries: Vec<String>,
    },
    /// Create an archive from files or directories
    Create {
        archive: PathBuf,
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        format: Option<String>,
        #[arg(short, long, default_value_t = 6)]
        level: u32,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Convert an archive from one format to another
    Convert {
        source: PathBuf,
        dest: PathBuf,
        #[arg(short, long, default_value_t = 6)]
        level: u32,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        out_password: Option<String>,
    },
    /// Test archive integrity
    Test {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// List all supported archive formats and extensions
    Formats {
        #[arg(long)]
        json: bool,
    },
    /// Compute CRC32 and SHA-256 checksums for a file
    Hash {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Split a file into numbered parts (.001, .002, ...)
    Split {
        file: PathBuf,
        /// Chunk size (supports K/M/G suffix, e.g. 10M)
        #[arg(short, long)]
        size: String,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
    /// Join numbered parts (.001, .002, ...) into a single file
    Join {
        first_part: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Compare two archives by entry path, size, and CRC32
    Diff {
        first: PathBuf,
        second: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Extract multiple archives in one batch
    BatchExtract {
        archives: Vec<PathBuf>,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        /// Extract each archive into its own subfolder
        #[arg(long)]
        subfolder: bool,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Benchmark compression and decompression codecs
    Bench {
        #[arg(long, default_value_t = 512)]
        size_kb: usize,
        #[arg(long)]
        json: bool,
    },
    /// Securely overwrite and delete files or directories
    Wipe {
        paths: Vec<PathBuf>,
        #[arg(short, long, default_value_t = 1)]
        passes: u32,
    },
    /// Preview a single file inside an archive without extracting everything
    Preview {
        archive: PathBuf,
        entry: String,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Install per-user Windows Explorer right-click context menu entries (HKCU)
    ShellInstall,
    /// Remove per-user Windows Explorer right-click context menu entries (HKCU)
    ShellUninstall,
    /// Create a PAR2 Reed-Solomon parity file for one or more input files
    Par2Create {
        par2_file: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(long, default_value = "4096")]
        slice_size: u64,
        #[arg(long, default_value = "4")]
        recovery_slices: usize,
    },
    /// Verify files against a PAR2 parity set
    Par2Verify {
        par2_file: PathBuf,
    },
    /// Verify and repair damaged/missing files using a PAR2 parity set
    Par2Repair {
        par2_file: PathBuf,
    },
}

fn parse_size(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, mult) = if let Some(n) = lower.strip_suffix("k").or_else(|| lower.strip_suffix("kb")) {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix("m").or_else(|| lower.strip_suffix("mb")) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("g").or_else(|| lower.strip_suffix("gb")) {
        (n, 1024u64 * 1024 * 1024)
    } else {
        (lower.as_str(), 1u64)
    };
    let val: u64 = num_str.trim().parse()?;
    Ok(val * mult)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let bucket = RustBucket::new();

    match cli.command {
        Commands::List {
            archive,
            json,
            password,
        } => {
            let entries = bucket.list_with_password(&archive, password.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                println!("{:<6} {:>12} {:>12}  NAME", "TYPE", "SIZE", "PACKED");
                println!("{}", "-".repeat(64));
                for entry in &entries {
                    let kind = match entry.kind {
                        EntryKind::Directory => "DIR",
                        EntryKind::File => "FILE",
                        EntryKind::Symlink => "LINK",
                        EntryKind::Other => "OTHER",
                    };
                    let packed = entry
                        .compressed_size
                        .map(format_bytes)
                        .unwrap_or_else(|| "-".into());
                    println!(
                        "{:<6} {:>12} {:>12}  {}",
                        kind,
                        format_bytes(entry.size),
                        packed,
                        entry.path
                    );
                }
                println!("\nTotal entries: {}", entries.len());
            }
        }
        Commands::Info {
            archive,
            json,
            password,
        } => {
            let info = bucket.info_with_password(&archive, password.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("Format:       {} ({})", info.format_name, info.format_id);
                println!("Entries:      {} ({} files, {} dirs)", info.entry_count, info.file_count, info.dir_count);
                println!("Uncompressed: {}", format_bytes(info.total_uncompressed_size));
                println!("Archive size: {}", format_bytes(info.archive_file_size));
            }
        }
        Commands::Extract {
            archive,
            output,
            no_overwrite,
            password,
            entries,
        } => {
            let opts = ExtractOptions {
                overwrite: !no_overwrite,
                preserve_permissions: true,
                password,
                only_entries: if entries.is_empty() { None } else { Some(entries) },
                progress_tx: None,
            };
            let count = bucket.extract(&archive, &output, &opts)?;
            println!("Extracted {count} entries into {}", output.display());
        }
        Commands::Create {
            archive,
            inputs,
            format,
            level,
            password,
        } => {
            let input_refs: Vec<&std::path::Path> = inputs.iter().map(|p| p.as_path()).collect();
            let opts = CreateOptions {
                level,
                format_override: format,
                password,
            };
            let count = bucket.create(&archive, &input_refs, &opts)?;
            println!("Created {} ({count} entries)", archive.display());
        }
        Commands::Convert {
            source,
            dest,
            level,
            password,
            out_password,
        } => {
            let extract_opts = ExtractOptions {
                password,
                ..Default::default()
            };
            let create_opts = CreateOptions {
                level,
                password: out_password,
                ..Default::default()
            };
            let count = bucket.convert(&source, &dest, &extract_opts, &create_opts)?;
            println!(
                "Converted {} -> {} ({count} entries)",
                source.display(),
                dest.display()
            );
        }
        Commands::Test { archive, password } => {
            let report = bucket.test_with_password(&archive, password.as_deref())?;
            if report.ok {
                println!(
                    "OK: {} ({} entries verified)",
                    report.format_id, report.entries_checked
                );
            } else {
                eprintln!(
                    "FAILED: {} ({} errors across {} entries)",
                    report.format_id,
                    report.errors.len(),
                    report.entries_checked
                );
                for err in &report.errors {
                    eprintln!("  - {err}");
                }
                std::process::exit(1);
            }
        }
        Commands::Formats { json } => {
            let formats = bucket.registry().all();
            if json {
                println!("{}", serde_json::to_string_pretty(formats)?);
            } else {
                let total_exts: usize = formats.iter().map(|f| f.extensions.len()).sum();
                println!(
                    "{:<10} {:<26} {:<7} EXTENSIONS",
                    "ID", "NAME", "R/W/T"
                );
                println!("{}", "-".repeat(80));
                for f in formats {
                    let rwt = format!(
                        "{}/{}/{}",
                        if f.capabilities.read { 'R' } else { '-' },
                        if f.capabilities.write { 'W' } else { '-' },
                        if f.capabilities.test { 'T' } else { '-' },
                    );
                    println!(
                        "{:<10} {:<26} {:<7} {}",
                        f.id,
                        f.name,
                        rwt,
                        f.extensions.join(", ")
                    );
                }
                println!(
                    "\n{} format handlers, {} supported extensions.",
                    formats.len(),
                    total_exts
                );
            }
        }
        Commands::Hash { file, json } => {
            let hashes = compute_file_hashes(&file)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&hashes)?);
            } else {
                println!("File:   {}", file.display());
                println!("Size:   {} ({})", format_bytes(hashes.size), hashes.size);
                println!("CRC32:  {:08X}", hashes.crc32);
                println!("SHA256: {}", hashes.sha256);
            }
        }
        Commands::Split { file, size, output } => {
            let chunk_size = parse_size(&size)?;
            let parts = split_file(&file, &output, chunk_size)?;
            println!("Created {} part(s) in {}", parts.len(), output.display());
        }
        Commands::Join { first_part, output } => {
            let total = join_files(&first_part, &output)?;
            println!("Joined {} ({}) into {}", format_bytes(total), total, output.display());
        }
        Commands::Diff {
            first,
            second,
            json,
        } => {
            let diff = bucket.diff(&first, &second)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                println!("Identical entries: {}", diff.identical_count);
                for p in &diff.only_in_first {
                    println!("- {p}");
                }
                for p in &diff.only_in_second {
                    println!("+ {p}");
                }
                for p in &diff.modified {
                    println!("~ {p}");
                }
            }
        }
        Commands::BatchExtract {
            archives,
            output,
            subfolder,
            password,
        } => {
            let refs: Vec<&std::path::Path> = archives.iter().map(|p| p.as_path()).collect();
            let opts = ExtractOptions {
                password,
                ..Default::default()
            };
            let results = bucket.batch_extract(&refs, &output, subfolder, &opts)?;
            for (dest, count) in results {
                println!("Extracted {count} entries into {}", dest.display());
            }
        }
        Commands::Bench { size_kb, json } => {
            let rows = run_benchmark(size_kb)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!(
                    "{:<10} {:>14} {:>16} {:>10}",
                    "FORMAT", "COMP (MiB/s)", "DECOMP (MiB/s)", "RATIO"
                );
                println!("{}", "-".repeat(56));
                for r in &rows {
                    println!(
                        "{:<10} {:>14.2} {:>16.2} {:>9.1}%",
                        r.format_id, r.compress_mb_s, r.decompress_mb_s, r.ratio_pct
                    );
                }
            }
        }
        Commands::Wipe { paths, passes } => {
            let mut total = 0usize;
            for p in &paths {
                total += secure_wipe(p, passes)?;
            }
            println!("Securely wiped {total} file(s) ({passes} pass(es))");
        }
        Commands::Preview {
            archive,
            entry,
            password,
        } => {
            let bytes = bucket.read_entry(&archive, &entry, password.as_deref())?;
            match String::from_utf8(bytes) {
                Ok(text) => print!("{text}"),
                Err(e) => {
                    let raw = e.into_bytes();
                    println!("Binary file ({} bytes), first 64 bytes:", raw.len());
                    for b in raw.iter().take(64) {
                        print!("{b:02X} ");
                    }
                    println!();
                }
            }
        }
        #[cfg(target_os = "windows")]
        Commands::ShellInstall => {
            let exe = std::env::current_exe()?;
            let exe_str = exe.display();
            let gui_exe = exe
                .parent()
                .map(|p| p.join("rustbucket-gui.exe"))
                .filter(|p| p.exists())
                .unwrap_or_else(|| exe.clone());
            let gui_str = gui_exe.display();

            let entries = [
                (
                    r"HKCU\Software\Classes\*\shell\RustBucketExtractHere",
                    "Extract Here (RustBucket)",
                    format!(r#""{exe_str}" extract "%1" -o ."#),
                ),
                (
                    r"HKCU\Software\Classes\*\shell\RustBucketExtractSubfolder",
                    "Extract to Subfolder (RustBucket)",
                    format!(r#""{exe_str}" batch-extract "%1" --subfolder -o ."#),
                ),
                (
                    r"HKCU\Software\Classes\*\shell\RustBucketCompress",
                    "Compress to .tar.zst (RustBucket)",
                    format!(r#""{exe_str}" create "%1.tar.zst" "%1""#),
                ),
            ];
            for (key, label, cmd) in entries {
                let status1 = std::process::Command::new("reg.exe")
                    .args(["add", key, "/ve", "/d", label, "/f"])
                    .status()?;
                let cmd_key = format!(r"{key}\command");
                let status2 = std::process::Command::new("reg.exe")
                    .args(["add", &cmd_key, "/ve", "/d", &cmd, "/f"])
                    .status()?;
                if !status1.success() || !status2.success() {
                    anyhow::bail!("reg.exe failed while installing {key}");
                }
            }

            let prog_id = r"HKCU\Software\Classes\RustBucket.Archive";
            let open_cmd_key = format!(r"{prog_id}\shell\open\command");
            let open_cmd = format!(r#""{gui_str}" "%1""#);
            let s1 = std::process::Command::new("reg.exe")
                .args(["add", prog_id, "/ve", "/d", "RustBucket Archive", "/f"])
                .status()?;
            let s2 = std::process::Command::new("reg.exe")
                .args(["add", &open_cmd_key, "/ve", "/d", &open_cmd, "/f"])
                .status()?;
            if !s1.success() || !s2.success() {
                anyhow::bail!("reg.exe failed while registering RustBucket.Archive ProgID");
            }

            for ext in [".7z", ".rar", ".tar", ".tgz", ".zst", ".xz", ".cab", ".wim", ".iso"] {
                let ext_key = format!(r"HKCU\Software\Classes\{ext}");
                let s = std::process::Command::new("reg.exe")
                    .args(["add", &ext_key, "/ve", "/d", "RustBucket.Archive", "/f"])
                    .status()?;
                if !s.success() {
                    anyhow::bail!("reg.exe failed while associating {ext}");
                }
            }
            println!(
                "Installed RustBucket Explorer context menu and archive file associations (HKCU)."
            );
        }
        #[cfg(not(target_os = "windows"))]
        Commands::ShellInstall => {
            println!("Shell integration is automatic via .desktop / mimeapps on Linux/macOS; Windows HKCU registry install skipped.");
        }
        #[cfg(target_os = "windows")]
        Commands::ShellUninstall => {
            for key in [
                r"HKCU\Software\Classes\*\shell\RustBucketExtractHere",
                r"HKCU\Software\Classes\*\shell\RustBucketExtractSubfolder",
                r"HKCU\Software\Classes\*\shell\RustBucketCompress",
                r"HKCU\Software\Classes\RustBucket.Archive",
            ] {
                let _ = std::process::Command::new("reg.exe")
                    .args(["delete", key, "/f"])
                    .status();
            }
            for ext in [".7z", ".rar", ".tar", ".tgz", ".zst", ".xz", ".cab", ".wim", ".iso"] {
                let ext_key = format!(r"HKCU\Software\Classes\{ext}");
                let _ = std::process::Command::new("reg.exe")
                    .args(["delete", &ext_key, "/f"])
                    .status();
            }
            println!(
                "Removed RustBucket Explorer context menu and archive file associations (HKCU)."
            );
        }
        #[cfg(not(target_os = "windows"))]
        Commands::ShellUninstall => {
            println!("Windows HKCU shell uninstall skipped on non-Windows platform.");
        }
        Commands::Par2Create {
            par2_file,
            inputs,
            slice_size,
            recovery_slices,
        } => {
            let refs: Vec<&std::path::Path> = inputs.iter().map(|p| p.as_path()).collect();
            rustbucket_core::create_par2(&par2_file, &refs, slice_size, recovery_slices)?;
            println!(
                "Created PAR2 parity file {} ({recovery_slices} recovery slices, slice size {slice_size} B).",
                par2_file.display()
            );
        }
        Commands::Par2Verify { par2_file } => {
            let rep = rustbucket_core::verify_par2(&par2_file)?;
            println!(
                "PAR2 verify: {} file(s), {} damaged slice(s), {} recovery slice(s) available.",
                rep.files.len(),
                rep.damaged_slices,
                rep.recovery_slices_available
            );
            for f in &rep.files {
                println!(
                    "  {} — {}/{} slices OK (full MD5 {})",
                    f.name,
                    f.slices_ok,
                    f.slices_total,
                    if f.full_md5_ok { "OK" } else { "DAMAGED" }
                );
            }
            if !rep.all_ok {
                std::process::exit(1);
            }
        }
        Commands::Par2Repair { par2_file } => {
            let rep = rustbucket_core::repair_par2(&par2_file)?;
            println!(
                "PAR2 repair: repaired {} file(s), remaining damaged slices: {}.",
                rep.repaired_files, rep.damaged_slices
            );
            if !rep.all_ok {
                std::process::exit(1);
            }
        }
    }

    Ok(())
}
