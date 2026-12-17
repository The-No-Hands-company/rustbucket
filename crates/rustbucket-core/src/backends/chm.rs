use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct ChmBackend;

struct ChmEntry {
    path: String,
    section: u64,
    offset: u64,
    length: u64,
}

fn read_encint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val = (val << 7) | ((b & 0x7F) as u64);
        if b & 0x80 == 0 {
            return Some(val);
        }
    }
    None
}

fn parse_chm(data: &[u8]) -> Result<(u64, Vec<ChmEntry>, Vec<ChmEntry>)> {
    if data.len() < 96 || &data[0..4] != b"ITSF" {
        return Err(BucketError::InvalidArchive {
            format: "chm".into(),
            message: "Invalid ITSF/CHM header".into(),
        });
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let dir_header_offset = if version >= 3 {
        u64::from_le_bytes(data[0x40..0x48].try_into().unwrap()) as usize
    } else {
        u64::from_le_bytes(data[0x38..0x40].try_into().unwrap()) as usize
    };
    let data_offset = if version >= 3 && data.len() >= 0x60 {
        u64::from_le_bytes(data[0x58..0x60].try_into().unwrap())
    } else {
        (dir_header_offset as u64) + 0x54
    };

    if dir_header_offset + 0x54 > data.len() || &data[dir_header_offset..dir_header_offset + 4] != b"ITSP" {
        return Err(BucketError::InvalidArchive {
            format: "chm".into(),
            message: "Invalid ITSP directory header".into(),
        });
    }
    let hdr_len = u32::from_le_bytes(data[dir_header_offset + 8..dir_header_offset + 12].try_into().unwrap()) as usize;
    let chunk_size = u32::from_le_bytes(data[dir_header_offset + 16..dir_header_offset + 20].try_into().unwrap()) as usize;
    let num_chunks = u32::from_le_bytes(data[dir_header_offset + 28..dir_header_offset + 32].try_into().unwrap()) as usize;

    let mut entries = Vec::new();
    let mut meta_entries = Vec::new();
    let chunks_start = dir_header_offset + hdr_len;
    for i in 0..num_chunks {
        let c_start = chunks_start + i * chunk_size;
        if c_start + chunk_size > data.len() {
            break;
        }
        let chunk = &data[c_start..c_start + chunk_size];
        if &chunk[0..4] != b"PMGL" {
            continue;
        }
        let free_space = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
        let end = chunk_size.saturating_sub(free_space);
        let mut pos = 20;
        while pos < end {
            let Some(name_len) = read_encint(chunk, &mut pos) else {
                break;
            };
            let nlen = name_len as usize;
            if pos + nlen > end {
                break;
            }
            let raw_name = String::from_utf8_lossy(&chunk[pos..pos + nlen]).to_string();
            pos += nlen;
            let Some(section) = read_encint(chunk, &mut pos) else {
                break;
            };
            let Some(offset) = read_encint(chunk, &mut pos) else {
                break;
            };
            let Some(length) = read_encint(chunk, &mut pos) else {
                break;
            };
            let clean = raw_name.trim_start_matches('/').to_string();
            if clean.starts_with("::DataSpace/") {
                meta_entries.push(ChmEntry {
                    path: clean,
                    section,
                    offset,
                    length,
                });
            } else if !clean.is_empty() && !clean.starts_with("::") && !clean.starts_with('#') && !clean.starts_with('$') {
                entries.push(ChmEntry {
                    path: clean,
                    section,
                    offset,
                    length,
                });
            }
        }
    }
    Ok((data_offset, entries, meta_entries))
}

fn decompress_chm_section1(data: &[u8], data_offset: u64, meta: &[ChmEntry]) -> Option<Vec<u8>> {
    let content = meta.iter().find(|e| e.path.ends_with("MSCompressed/Content"))?;
    let control = meta.iter().find(|e| e.path.ends_with("MSCompressed/ControlData"))?;
    let reset_tbl = meta.iter().find(|e| e.path.ends_with("MSCompressed/ResetTable"))?;

    let ctrl_start = (data_offset + control.offset) as usize;
    let ctrl_end = ctrl_start.checked_add(control.length as usize)?;
    if ctrl_end > data.len() || control.length < 28 {
        return None;
    }
    let window_size = u32::from_le_bytes(data[ctrl_start + 16..ctrl_start + 20].try_into().ok()?);
    let reset_interval = u32::from_le_bytes(data[ctrl_start + 20..ctrl_start + 24].try_into().ok()?);

    let rt_start = (data_offset + reset_tbl.offset) as usize;
    let rt_end = rt_start.checked_add(reset_tbl.length as usize)?;
    if rt_end > data.len() || reset_tbl.length < 40 {
        return None;
    }
    let uncompressed_len = u64::from_le_bytes(data[rt_start + 16..rt_start + 24].try_into().ok()?) as usize;
    let frame_len = u64::from_le_bytes(data[rt_start + 8..rt_start + 16].try_into().ok()?);
    let _ = frame_len;

    let c_start = (data_offset + content.offset) as usize;
    let c_end = c_start.checked_add(content.length as usize)?;
    if c_end > data.len() {
        return None;
    }
    let compressed = &data[c_start..c_end];

    let win = match window_size {
        0x8000 => lzxd::WindowSize::KB32,
        0x10000 => lzxd::WindowSize::KB64,
        0x20000 => lzxd::WindowSize::KB128,
        0x40000 => lzxd::WindowSize::KB256,
        0x80000 => lzxd::WindowSize::KB512,
        0x100000 => lzxd::WindowSize::MB1,
        0x200000 => lzxd::WindowSize::MB2,
        _ => lzxd::WindowSize::KB32,
    };

    let mut lzxd = lzxd::Lzxd::new(win);
    let mut out = Vec::with_capacity(uncompressed_len.min(64 * 1024 * 1024));
    let chunk_sz = 32768usize;
    let mut pos = 0usize;
    let mut since_reset = 0usize;
    let reset_bytes = (reset_interval as usize).saturating_mul(chunk_sz).max(chunk_sz);

    while pos < compressed.len() && out.len() < uncompressed_len {
        let end = (pos + chunk_sz).min(compressed.len());
        let target = (uncompressed_len - out.len()).min(chunk_sz);
        if let Ok(dec) = lzxd.decompress_next(&compressed[pos..end], target) {
            out.extend_from_slice(dec);
        } else {
            break;
        }
        pos = end;
        since_reset += target;
        if since_reset >= reset_bytes {
            lzxd = lzxd::Lzxd::new(win);
            since_reset = 0;
        }
    }
    Some(out)
}

impl ArchiveBackend for ChmBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let data = std::fs::read(archive_path)?;
        let (_, entries, _) = parse_chm(&data)?;
        Ok(entries
            .into_iter()
            .map(|e| ArchiveEntry {
                path: e.path,
                kind: if e.length == 0 && e.offset == 0 {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: e.length,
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
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let data = std::fs::read(archive_path)?;
        let (data_offset, entries, meta_entries) = parse_chm(&data)?;
        let section1 = decompress_chm_section1(&data, data_offset, &meta_entries);
        let mut count = 0usize;

        for e in entries {
            if e.length == 0 || !opts.should_extract(&e.path) {
                continue;
            }
            let slice: &[u8] = if e.section == 0 {
                let start = (data_offset + e.offset) as usize;
                let end = start.saturating_add(e.length as usize);
                if end > data.len() {
                    return Err(BucketError::InvalidArchive {
                        format: desc.id.0.clone(),
                        message: format!("CHM entry out of bounds: {}", e.path),
                    });
                }
                &data[start..end]
            } else if e.section == 1 {
                let Some(s1) = &section1 else {
                    continue;
                };
                let start = e.offset as usize;
                let end = start.saturating_add(e.length as usize);
                if end > s1.len() {
                    continue;
                }
                &s1[start..end]
            } else {
                continue;
            };
            let rel = sanitize_entry_path(&e.path)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            out.write_all(slice)?;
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
        let data = std::fs::read(archive_path)?;
        let (_, entries, _) = parse_chm(&data)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
