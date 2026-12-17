use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use apple_dmg::DmgReader;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct DmgBackend;

struct HfsFile {
    path: String,
    size: u64,
    data: Vec<u8>,
}

fn read_be_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn read_be_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_u64(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8).map(|s| {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn read_hfs_fork(part: &[u8], fork_off: usize, block_size: u64) -> Option<(u64, Vec<u8>)> {
    let logical_size = read_be_u64(part, fork_off)?;
    let mut out = Vec::with_capacity(logical_size.min(64 * 1024 * 1024) as usize);
    for i in 0..8 {
        if out.len() as u64 >= logical_size {
            break;
        }
        let ext_off = fork_off + 16 + i * 8;
        let start_blk = read_be_u32(part, ext_off)? as u64;
        let blk_cnt = read_be_u32(part, ext_off + 4)? as u64;
        if blk_cnt == 0 {
            continue;
        }
        let byte_start = start_blk.checked_mul(block_size)? as usize;
        let byte_len = blk_cnt.checked_mul(block_size)? as usize;
        let end = byte_start.saturating_add(byte_len).min(part.len());
        if byte_start < end {
            let need = (logical_size - out.len() as u64) as usize;
            let take = need.min(end - byte_start);
            out.extend_from_slice(&part[byte_start..byte_start + take]);
        }
    }
    Some((logical_size, out))
}

fn parse_hfs_plus(part: &[u8]) -> Option<Vec<HfsFile>> {
    if part.len() < 1536 {
        return None;
    }
    let vh = &part[1024..];
    let sig = &vh[0..2];
    if sig != b"H+" && sig != b"HX" {
        return None;
    }
    let block_size = read_be_u32(vh, 40)? as u64;
    if block_size == 0 || !block_size.is_power_of_two() {
        return None;
    }
    let (_, catalog) = read_hfs_fork(part, 1024 + 272, block_size)?;
    if catalog.len() < 46 {
        return None;
    }
    let node_size = read_be_u16(&catalog, 32)? as usize;
    if node_size < 512 || catalog.len() < node_size {
        return None;
    }

    let mut folders: HashMap<u32, (u32, String)> = HashMap::new();
    let mut raw_files: Vec<(u32, String, u64, Vec<u8>)> = Vec::new();

    let node_count = catalog.len() / node_size;
    for n in 0..node_count {
        let node = &catalog[n * node_size..(n + 1) * node_size];
        if node[8] != 0xFF {
            // Not a leaf node
            continue;
        }
        let num_recs = read_be_u16(node, 10)? as usize;
        for r in 0..num_recs {
            let off_pos = node_size.checked_sub(2 * (r + 1))?;
            let rec_off = read_be_u16(node, off_pos)? as usize;
            if rec_off + 8 > node_size {
                continue;
            }
            let key_len = read_be_u16(node, rec_off)? as usize;
            let parent_id = read_be_u32(node, rec_off + 2)?;
            let name_chars = read_be_u16(node, rec_off + 6)? as usize;
            let name_start = rec_off + 8;
            let name_end = name_start + name_chars * 2;
            if name_end > node_size {
                continue;
            }
            let utf16: Vec<u16> = (0..name_chars)
                .filter_map(|i| read_be_u16(node, name_start + i * 2))
                .collect();
            let name = String::from_utf16_lossy(&utf16).replace(':', "/");
            let data_off = rec_off + 2 + key_len;
            if data_off + 12 > node_size {
                continue;
            }
            let rec_type = read_be_u16(node, data_off)?;
            match rec_type {
                1 => {
                    // Folder record
                    if let Some(folder_id) = read_be_u32(node, data_off + 8)
                        && !name.is_empty() {
                            folders.insert(folder_id, (parent_id, name));
                        }
                }
                2 => {
                    // File record: dataFork is at data_off + 88
                    if data_off + 88 + 80 <= node_size
                        && let Some((sz, bytes)) = read_hfs_fork(part, 0, block_size).and_then(|_| {
                            // Read fork descriptor from catalog node, data blocks from `part`
                            let logical_size = read_be_u64(node, data_off + 88)?;
                            let mut fdata = Vec::with_capacity(logical_size.min(16 * 1024 * 1024) as usize);
                            for i in 0..8 {
                                if fdata.len() as u64 >= logical_size {
                                    break;
                                }
                                let ext_off = data_off + 88 + 16 + i * 8;
                                let start_blk = read_be_u32(node, ext_off)? as u64;
                                let blk_cnt = read_be_u32(node, ext_off + 4)? as u64;
                                if blk_cnt == 0 {
                                    continue;
                                }
                                let bstart = start_blk.checked_mul(block_size)? as usize;
                                let blen = blk_cnt.checked_mul(block_size)? as usize;
                                let bend = bstart.saturating_add(blen).min(part.len());
                                if bstart < bend {
                                    let need = (logical_size - fdata.len() as u64) as usize;
                                    let take = need.min(bend - bstart);
                                    fdata.extend_from_slice(&part[bstart..bstart + take]);
                                }
                            }
                            Some((logical_size, fdata))
                        })
                            && !name.is_empty() {
                                raw_files.push((parent_id, name, sz, bytes));
                            }
                }
                _ => {}
            }
        }
    }

    let mut files = Vec::with_capacity(raw_files.len());
    for (mut pid, name, size, data) in raw_files {
        let mut parts = vec![name];
        let mut guard = 0usize;
        while pid > 2 && guard < 64 {
            if let Some((ppid, pname)) = folders.get(&pid) {
                parts.push(pname.clone());
                pid = *ppid;
            } else {
                break;
            }
            guard += 1;
        }
        parts.reverse();
        files.push(HfsFile {
            path: parts.join("/"),
            size,
            data,
        });
    }
    Some(files)
}

impl ArchiveBackend for DmgBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let mut dmg = DmgReader::open(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let part_meta: Vec<(String, u64, u64)> = dmg
            .plist()
            .partitions()
            .iter()
            .map(|p| {
                let clean = p.name.replace(['/', '\\', ':'], "_");
                let sz = p.table().map(|t| t.sector_count * 512).unwrap_or(0);
                (clean, sz, p.data.len() as u64)
            })
            .collect();

        let mut entries = Vec::new();
        for (i, (clean_name, size, comp_sz)) in part_meta.into_iter().enumerate() {
            if let Ok(part_bytes) = dmg.partition_data(i)
                && let Some(hfs_files) = parse_hfs_plus(&part_bytes)
                    && !hfs_files.is_empty() {
                        for f in hfs_files {
                            entries.push(ArchiveEntry {
                                path: format!("partition_{i}_{clean_name}/{}", f.path),
                                kind: EntryKind::File,
                                size: f.size,
                                compressed_size: None,
                                modified: None,
                                mode: None,
                                crc32: None,
                            });
                        }
                        continue;
                    }
            entries.push(ArchiveEntry {
                path: format!("partition_{i}_{clean_name}.img"),
                kind: EntryKind::File,
                size,
                compressed_size: Some(comp_sz),
                modified: None,
                mode: None,
                crc32: None,
            });
        }
        Ok(entries)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let mut dmg = DmgReader::open(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let part_names: Vec<String> = dmg
            .plist()
            .partitions()
            .iter()
            .enumerate()
            .map(|(i, p)| format!("partition_{i}_{}", p.name.replace(['/', '\\', ':'], "_")))
            .collect();

        let mut count = 0usize;
        for (i, base_name) in part_names.into_iter().enumerate() {
            let data = dmg.partition_data(i).map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;
            if let Some(hfs_files) = parse_hfs_plus(&data)
                && !hfs_files.is_empty() {
                    for f in hfs_files {
                        let full = format!("{base_name}/{}", f.path);
                        if !opts.should_extract(&full) {
                            continue;
                        }
                        let rel = sanitize_entry_path(&full)?;
                        let out_path = dest_dir.join(&rel);
                        if let Some(parent) = out_path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        if out_path.exists() && !opts.overwrite {
                            return Err(BucketError::AlreadyExists(out_path));
                        }
                        let mut out = BufWriter::new(File::create(&out_path)?);
                        out.write_all(&f.data)?;
                        count += 1;
                    }
                    continue;
                }
            let img_name = format!("{base_name}.img");
            if !opts.should_extract(&img_name) {
                continue;
            }
            let rel = sanitize_entry_path(&img_name)?;
            let out_path = dest_dir.join(&rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            out.write_all(&data)?;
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
        let mut dmg = DmgReader::open(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let count = dmg.plist().partitions().len();
        let mut errors = Vec::new();
        if let Err(e) = dmg.data_checksum() {
            errors.push(e.to_string());
        }
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: count,
            ok: errors.is_empty(),
            errors,
        })
    }
}
