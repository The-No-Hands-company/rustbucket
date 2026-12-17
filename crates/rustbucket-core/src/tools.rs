use crate::error::{BucketError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Cryptographic and integrity hashes for a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHashes {
    pub size: u64,
    pub crc32: u32,
    pub sha256: String,
}

/// Computes size, CRC32, and SHA-256 for `path` in a single streaming pass.
pub fn compute_file_hashes(path: &Path) -> Result<FileHashes> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut crc = crc32fast::Hasher::new();
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        crc.update(&buf[..n]);
        sha.update(&buf[..n]);
    }

    let digest = sha.finalize();
    let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect();

    Ok(FileHashes {
        size: total,
        crc32: crc.finalize(),
        sha256,
    })
}

/// Splits `src` into `.001`, `.002`, ... chunks of `chunk_size` bytes inside `dest_dir`.
pub fn split_file(src: &Path, dest_dir: &Path, chunk_size: u64) -> Result<Vec<PathBuf>> {
    if chunk_size == 0 {
        return Err(BucketError::Backend {
            format: "split".into(),
            message: "chunk_size must be greater than 0".into(),
        });
    }
    std::fs::create_dir_all(dest_dir)?;
    let base_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "part".to_string());

    let mut reader = BufReader::new(File::open(src)?);
    let mut parts = Vec::new();
    let mut idx = 1usize;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let mut written_in_part = 0u64;
        let part_path = dest_dir.join(format!("{base_name}.{idx:03}"));
        let mut writer: Option<BufWriter<File>> = None;

        while written_in_part < chunk_size {
            let max_read = ((chunk_size - written_in_part) as usize).min(buf.len());
            let n = reader.read(&mut buf[..max_read])?;
            if n == 0 {
                break;
            }
            let w = match &mut writer {
                Some(w) => w,
                None => {
                    let file = BufWriter::new(File::create(&part_path)?);
                    writer.insert(file)
                }
            };
            w.write_all(&buf[..n])?;
            written_in_part += n as u64;
        }

        if let Some(mut w) = writer {
            w.flush()?;
            parts.push(part_path);
            idx += 1;
        } else {
            break;
        }
    }

    Ok(parts)
}

/// Joins `.001`, `.002`, ... parts starting from `first_part` into `dest_file`.
pub fn join_files(first_part: &Path, dest_file: &Path) -> Result<u64> {
    let name = first_part
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| BucketError::UnsupportedFormat(first_part.to_path_buf()))?;

    let prefix = name.strip_suffix(".001").unwrap_or(&name);
    let parent = first_part.parent().unwrap_or_else(|| Path::new("."));

    if let Some(out_parent) = dest_file.parent()
        && !out_parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(out_parent)?;
    }

    let mut writer = BufWriter::new(File::create(dest_file)?);
    let mut total = 0u64;
    let mut idx = 1usize;

    loop {
        let part_path = parent.join(format!("{prefix}.{idx:03}"));
        if !part_path.exists() {
            if idx == 1 {
                return Err(BucketError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("First part not found: {}", part_path.display()),
                )));
            }
            break;
        }
        let mut reader = BufReader::new(File::open(&part_path)?);
        total += std::io::copy(&mut reader, &mut writer)?;
        idx += 1;
    }

    writer.flush()?;
    Ok(total)
}

/// Throughput and ratio result for a single codec in [`run_benchmark`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkRow {
    pub format_id: String,
    pub compress_mb_s: f64,
    pub decompress_mb_s: f64,
    pub ratio_pct: f64,
}

/// Benchmarks compression and decompression speed across core multi-file formats.
pub fn run_benchmark(payload_kb: usize) -> Result<Vec<BenchmarkRow>> {
    use crate::{CreateOptions, ExtractOptions, RustBucket};
    use std::time::Instant;

    let size_bytes = payload_kb.max(16) * 1024;
    // Semi-compressible deterministic payload
    let mut payload = Vec::with_capacity(size_bytes);
    for i in 0..size_bytes {
        payload.push(((i * 31 + (i >> 5)) & 0x7F) as u8);
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("rustbucket_bench_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&root)?;
    let input_path = root.join("bench_payload.bin");
    std::fs::write(&input_path, &payload)?;

    let bucket = RustBucket::new();
    let formats = ["zip", "tar.gz", "tar.zst", "tar.lz4", "tar.bz2", "tar.br", "tar.sz", "tar.xz", "7z"];
    let mut rows = Vec::with_capacity(formats.len());

    let res = (|| -> Result<()> {
        for fmt in formats {
            let arc = root.join(format!("bench.{fmt}"));
            let out_dir = root.join(format!("out_{fmt}"));

            let t0 = Instant::now();
            bucket.create(&arc, &[input_path.as_path()], &CreateOptions::default())?;
            let comp_secs = t0.elapsed().as_secs_f64().max(1e-6);

            let arc_size = std::fs::metadata(&arc)?.len() as f64;
            let t1 = Instant::now();
            bucket.extract(&arc, &out_dir, &ExtractOptions::default())?;
            let decomp_secs = t1.elapsed().as_secs_f64().max(1e-6);

            let mb = size_bytes as f64 / (1024.0 * 1024.0);
            rows.push(BenchmarkRow {
                format_id: fmt.to_string(),
                compress_mb_s: mb / comp_secs,
                decompress_mb_s: mb / decomp_secs,
                ratio_pct: (arc_size / size_bytes as f64) * 100.0,
            });
        }
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&root);
    res?;
    Ok(rows)
}

/// Securely overwrites a file (or directory tree) before deleting it.
pub fn secure_wipe(path: &Path, passes: u32) -> Result<usize> {
    let passes = passes.max(1);
    if path.is_dir() {
        let mut count = 0usize;
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            count += secure_wipe(&entry.path(), passes)?;
        }
        std::fs::remove_dir(path)?;
        return Ok(count);
    }

    let len = std::fs::metadata(path)?.len();
    {
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 64 * 1024];
        for pass in 0..passes {
            use std::io::{Seek, SeekFrom};
            file.seek(SeekFrom::Start(0))?;
            let fill = if pass + 1 == passes {
                0x00
            } else if pass % 2 == 0 {
                0xFF
            } else {
                0xAA
            };
            buf.fill(fill);
            let mut remaining = len;
            while remaining > 0 {
                let chunk = (remaining as usize).min(buf.len());
                file.write_all(&buf[..chunk])?;
                remaining -= chunk as u64;
            }
            file.flush()?;
            file.sync_all()?;
        }
    }
    std::fs::remove_file(path)?;
    Ok(1)
}
