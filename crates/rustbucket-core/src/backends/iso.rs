use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use iso9660_simple::{ISO9660, ISODirectoryEntry};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct IsoBackend;

struct FileIsoDevice(File);

impl iso9660_simple::Read for FileIsoDevice {
    fn read(&mut self, position: usize, data: &mut [u8]) -> Option<()> {
        self.0.seek(SeekFrom::Start(position as u64)).ok()?;
        self.0.read_exact(data).ok()?;
        Some(())
    }
}

fn collect_iso_dir(
    iso: &mut ISO9660,
    prefix: &str,
    lba: usize,
    data_len: usize,
    out: &mut Vec<(ArchiveEntry, ISODirectoryEntry)>,
) {
    let items: Vec<ISODirectoryEntry> = if lba == 0 && data_len == 0 {
        iso.read_root().collect()
    } else {
        iso.read_directory_sized(lba, data_len).collect()
    };

    for item in items {
        let name = item.name.trim();
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir = (item.record.flags & 0x02) != 0;
        if is_dir {
            let child_lba = item.lsb_position() as usize;
            let child_len = item.file_size() as usize;
            out.push((
                ArchiveEntry {
                    path: full.clone(),
                    kind: EntryKind::Directory,
                    size: 0,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                },
                item,
            ));
            collect_iso_dir(iso, &full, child_lba, child_len, out);
        } else {
            out.push((
                ArchiveEntry {
                    path: full,
                    kind: EntryKind::File,
                    size: item.file_size() as u64,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                },
                item,
            ));
        }
    }
}

fn open_iso(archive_path: &Path, desc: &FormatDescriptor) -> Result<ISO9660> {
    let file = File::open(archive_path)?;
    ISO9660::from_device(FileIsoDevice(file)).ok_or_else(|| BucketError::InvalidArchive {
        format: desc.id.0.clone(),
        message: "Not a valid ISO-9660 image".into(),
    })
}

fn cso_unpacked_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"CISO" {
        return Err(BucketError::InvalidArchive {
            format: "cso".into(),
            message: "Invalid CISO header".into(),
        });
    }
    Ok(u64::from_le_bytes(hdr[8..16].try_into().unwrap()))
}

fn extract_cso(path: &Path, out_path: &Path) -> Result<()> {
    let data = std::fs::read(path)?;
    if data.len() < 24 || &data[0..4] != b"CISO" {
        return Err(BucketError::InvalidArchive {
            format: "cso".into(),
            message: "Invalid CISO header".into(),
        });
    }
    let total_bytes = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let block_size = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let align = data[21];
    let num_blocks = total_bytes.div_ceil(block_size as u64) as usize;
    let idx_start = 24usize;
    if idx_start + (num_blocks + 1) * 4 > data.len() {
        return Err(BucketError::InvalidArchive {
            format: "cso".into(),
            message: "Truncated CISO index table".into(),
        });
    }

    let mut out = BufWriter::new(File::create(out_path)?);
    let mut written = 0u64;
    for i in 0..num_blocks {
        let raw_idx = u32::from_le_bytes(data[idx_start + i * 4..idx_start + i * 4 + 4].try_into().unwrap());
        let next_idx = u32::from_le_bytes(data[idx_start + (i + 1) * 4..idx_start + (i + 1) * 4 + 4].try_into().unwrap());
        let uncompressed = (raw_idx & 0x8000_0000) != 0;
        let off = ((raw_idx & 0x7FFF_FFFF) as usize) << align;
        let next_off = ((next_idx & 0x7FFF_FFFF) as usize) << align;
        let to_write = (total_bytes - written).min(block_size as u64) as usize;

        if off >= data.len() {
            break;
        }
        let end = next_off.min(data.len());
        if uncompressed {
            let take = to_write.min(end.saturating_sub(off));
            out.write_all(&data[off..off + take])?;
            if take < to_write {
                out.write_all(&vec![0u8; to_write - take])?;
            }
        } else {
            let mut dec = flate2::read::DeflateDecoder::new(&data[off..end]);
            let mut buf = Vec::with_capacity(to_write);
            let _ = dec.read_to_end(&mut buf);
            buf.resize(to_write, 0);
            out.write_all(&buf)?;
        }
        written += to_write as u64;
    }
    out.flush()?;
    Ok(())
}

fn isz_unpacked_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 64];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"IsZ!" {
        return Err(BucketError::InvalidArchive {
            format: "isz".into(),
            message: "Invalid ISZ header".into(),
        });
    }
    let sect_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
    let total_sectors = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as u64;
    Ok(sect_size * total_sectors)
}

fn chd_logical_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 64];
    f.read_exact(&mut hdr)?;
    if &hdr[0..8] != b"MComprHD" {
        return Err(BucketError::InvalidArchive {
            format: "chd".into(),
            message: "Invalid MAME CHD header".into(),
        });
    }
    let version = u32::from_be_bytes(hdr[12..16].try_into().unwrap());
    let logical = if version >= 5 {
        u64::from_be_bytes(hdr[32..40].try_into().unwrap())
    } else {
        u64::from_be_bytes(hdr[28..36].try_into().unwrap())
    };
    Ok(logical)
}

fn extract_chd(path: &Path, out_path: &Path) -> Result<()> {
    let data = std::fs::read(path)?;
    if data.len() < 124 || &data[0..8] != b"MComprHD" {
        return Err(BucketError::InvalidArchive {
            format: "chd".into(),
            message: "Invalid or truncated MAME CHD header".into(),
        });
    }
    let version = u32::from_be_bytes(data[12..16].try_into().unwrap());
    if version < 5 {
        let logical = u64::from_be_bytes(data[28..36].try_into().unwrap()) as usize;
        let mut out = BufWriter::new(File::create(out_path)?);
        let start = 120usize.min(data.len());
        let take = logical.min(data.len().saturating_sub(start));
        out.write_all(&data[start..start + take])?;
        if take < logical {
            out.write_all(&vec![0u8; logical - take])?;
        }
        out.flush()?;
        return Ok(());
    }
    let logical = u64::from_be_bytes(data[32..40].try_into().unwrap()) as usize;
    let map_off = u64::from_be_bytes(data[40..48].try_into().unwrap()) as usize;
    let hunk_bytes = u32::from_be_bytes(data[56..60].try_into().unwrap()) as usize;
    if hunk_bytes == 0 || map_off == 0 || map_off >= data.len() {
        let mut out = BufWriter::new(File::create(out_path)?);
        let start = 124usize.min(data.len());
        let take = logical.min(data.len().saturating_sub(start));
        out.write_all(&data[start..start + take])?;
        if take < logical {
            out.write_all(&vec![0u8; logical - take])?;
        }
        out.flush()?;
        return Ok(());
    }

    let total_hunks = logical.div_ceil(hunk_bytes);
    let mut out = BufWriter::new(File::create(out_path)?);
    let mut written = 0usize;
    for h in 0..total_hunks {
        let eoff = map_off + h * 12;
        if eoff + 12 > data.len() {
            break;
        }
        let ctype = data[eoff];
        let clen = u32::from_be_bytes([0, data[eoff + 1], data[eoff + 2], data[eoff + 3]]) as usize;
        let off = u64::from_be_bytes([
            0,
            0,
            data[eoff + 4],
            data[eoff + 5],
            data[eoff + 6],
            data[eoff + 7],
            data[eoff + 8],
            data[eoff + 9],
        ]) as usize;
        let need = (logical - written).min(hunk_bytes);
        let mut buf = Vec::with_capacity(need);
        if off + clen <= data.len() {
            let slice = &data[off..off + clen];
            if ctype < 4 {
                let comp_tag = &data[16 + (ctype as usize) * 4..20 + (ctype as usize) * 4];
                if comp_tag == b"zlib" {
                    let mut dec = flate2::read::DeflateDecoder::new(slice);
                    let _ = dec.read_to_end(&mut buf);
                } else if comp_tag == b"lzma"
                    && let Ok(stream) = liblzma::stream::Stream::new_lzma_decoder(u64::MAX) {
                        let mut dec = liblzma::read::XzDecoder::new_stream(slice, stream);
                        let _ = dec.read_to_end(&mut buf);
                    }
            } else if ctype == 4 {
                // Uncompressed hunk
                buf.extend_from_slice(&slice[..need.min(slice.len())]);
            }
        }
        buf.resize(need, 0);
        out.write_all(&buf)?;
        written += need;
    }
    out.flush()?;
    Ok(())
}

impl ArchiveBackend for IsoBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        if desc.id.0 == "chd" {
            let size = chd_logical_size(archive_path)?;
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("disc");
            return Ok(vec![ArchiveEntry {
                path: format!("{stem}.img"),
                kind: EntryKind::File,
                size,
                compressed_size: Some(std::fs::metadata(archive_path)?.len()),
                modified: None,
                mode: None,
                crc32: None,
            }]);
        }
        if desc.id.0 == "isz" {
            let size = isz_unpacked_size(archive_path)?;
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("disc");
            return Ok(vec![ArchiveEntry {
                path: format!("{stem}.iso"),
                kind: EntryKind::File,
                size,
                compressed_size: Some(std::fs::metadata(archive_path)?.len()),
                modified: None,
                mode: None,
                crc32: None,
            }]);
        }
        if desc.id.0 == "cso" {
            let size = cso_unpacked_size(archive_path)?;
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("disc");
            return Ok(vec![ArchiveEntry {
                path: format!("{stem}.iso"),
                kind: EntryKind::File,
                size,
                compressed_size: Some(std::fs::metadata(archive_path)?.len()),
                modified: None,
                mode: None,
                crc32: None,
            }]);
        }
        let mut iso = open_iso(archive_path, desc)?;
        let mut items = Vec::new();
        collect_iso_dir(&mut iso, "", 0, 0, &mut items);
        Ok(items.into_iter().map(|(e, _)| e).collect())
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        if desc.id.0 == "chd" {
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("disc");
            let name = format!("{stem}.img");
            if !opts.should_extract(&name) {
                return Ok(0);
            }
            let out_path = dest_dir.join(sanitize_entry_path(&name)?);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            extract_chd(archive_path, &out_path)?;
            return Ok(1);
        }
        if desc.id.0 == "cso" {
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("disc");
            let name = format!("{stem}.iso");
            if !opts.should_extract(&name) {
                return Ok(0);
            }
            let out_path = dest_dir.join(name);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            extract_cso(archive_path, &out_path)?;
            return Ok(1);
        }
        let mut iso = open_iso(archive_path, desc)?;
        let mut items = Vec::new();
        collect_iso_dir(&mut iso, "", 0, 0, &mut items);

        let mut count = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        for (entry, raw) in items {
            if !opts.should_extract(&entry.path) {
                continue;
            }
            let rel = sanitize_entry_path(&entry.path)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel);
            if entry.kind == EntryKind::Directory {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = BufWriter::new(File::create(&out_path)?);
                let mut offset = 0usize;
                loop {
                    let n = iso.read_file(&raw, offset, &mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                    offset += n;
                }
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
        if desc.id.0 == "cso" || desc.id.0 == "isz" || desc.id.0 == "chd" {
            let entries = self.list(archive_path, desc)?;
            return Ok(TestReport {
                format_id: desc.id.0.clone(),
                entries_checked: entries.len(),
                ok: true,
                errors: Vec::new(),
            });
        }
        let mut iso = open_iso(archive_path, desc)?;
        let mut items = Vec::new();
        collect_iso_dir(&mut iso, "", 0, 0, &mut items);

        let mut errors = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        for (entry, raw) in &items {
            if entry.kind == EntryKind::File {
                let mut offset = 0usize;
                while offset < entry.size as usize {
                    match iso.read_file(raw, offset, &mut buf) {
                        Some(0) | None => {
                            errors.push(format!("{}: unexpected EOF reading ISO extent", entry.path));
                            break;
                        }
                        Some(n) => offset += n,
                    }
                }
            }
        }

        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: items.len(),
            ok: errors.is_empty(),
            errors,
        })
    }
}
