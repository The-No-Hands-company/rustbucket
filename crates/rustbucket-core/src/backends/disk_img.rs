use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct DiskImageBackend;

struct PartitionSlice {
    name: String,
    offset: u64,
    size: u64,
}

fn inspect_partitions(path: &Path) -> Result<Vec<PartitionSlice>> {
    // Try GPT first
    if let Ok(disk) = gpt::GptConfig::new().writable(false).open(path) {
        let mut parts = Vec::new();
        for (id, part) in disk.partitions() {
            let offset = part.first_lba * 512;
            let sectors = part.last_lba.saturating_sub(part.first_lba) + 1;
            let size = sectors * 512;
            let label = part.name.trim().replace(['/', '\\', ':', '\0'], "_");
            let fname = if label.is_empty() {
                format!("partition_{id}.img")
            } else {
                format!("partition_{id}_{label}.img")
            };
            parts.push(PartitionSlice {
                name: fname,
                offset,
                size,
            });
        }
        if !parts.is_empty() {
            return Ok(parts);
        }
    }

    // Fallback to MBR at sector 0
    let mut file = File::open(path)?;
    let mut mbr = [0u8; 512];
    file.read_exact(&mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err(BucketError::InvalidArchive {
            format: "disk".into(),
            message: "No valid GPT or MBR partition table found".into(),
        });
    }

    let mut parts = Vec::new();
    for i in 0..4 {
        let base = 446 + i * 16;
        let ptype = mbr[base + 4];
        if ptype == 0 {
            continue;
        }
        let start_lba = u32::from_le_bytes(mbr[base + 8..base + 12].try_into().unwrap()) as u64;
        let sector_count =
            u32::from_le_bytes(mbr[base + 12..base + 16].try_into().unwrap()) as u64;
        if sector_count > 0 {
            parts.push(PartitionSlice {
                name: format!("partition_{}_type_{ptype:02X}.img", i + 1),
                offset: start_lba * 512,
                size: sector_count * 512,
            });
        }
    }

    if parts.is_empty() {
        return Err(BucketError::InvalidArchive {
            format: "disk".into(),
            message: "Partition table contains no active partitions".into(),
        });
    }
    Ok(parts)
}

impl ArchiveBackend for DiskImageBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let parts = inspect_partitions(archive_path)?;
        Ok(parts
            .into_iter()
            .map(|p| ArchiveEntry {
                path: p.name,
                kind: EntryKind::File,
                size: p.size,
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            })
            .collect())
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        _desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let parts = inspect_partitions(archive_path)?;
        let mut src = File::open(archive_path)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut count = 0usize;

        for part in parts {
            if !opts.should_extract(&part.name) {
                continue;
            }
            let rel = sanitize_entry_path(&part.name)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            src.seek(SeekFrom::Start(part.offset))?;
            let mut out = BufWriter::new(File::create(&out_path)?);
            let mut remaining = part.size;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = src.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            count += 1;
        }
        Ok(count)
    }

    fn create(
        &self,
        _archive_path: &Path,
        _inputs: &[&Path],
        desc: &FormatDescriptor,
        _opts: &CreateOptions,
    ) -> Result<usize> {
        Err(BucketError::UnsupportedOperation {
            format: desc.id.0.clone(),
            operation: "create",
        })
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let parts = inspect_partitions(archive_path)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: parts.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
