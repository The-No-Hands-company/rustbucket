use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct GameArchiveBackend;

struct GameEntry {
    path: String,
    offset: u64,
    size: u64,
}

fn read_wad_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)?;
    let magic = &hdr[0..4];
    if magic != b"IWAD" && magic != b"PWAD" && magic != b"WAD2" && magic != b"WAD3" {
        return Err(BucketError::InvalidArchive {
            format: "wad".into(),
            message: "Invalid WAD header".into(),
        });
    }
    let count = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let dir_off = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    file.seek(SeekFrom::Start(dir_off))?;

    let is_quake = magic == b"WAD2" || magic == b"WAD3";
    let mut entries = Vec::with_capacity(count);
    if is_quake {
        let mut rec = [0u8; 32];
        for _ in 0..count {
            file.read_exact(&mut rec)?;
            let offset = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as u64;
            let size = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as u64;
            let name = String::from_utf8_lossy(&rec[16..32])
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                entries.push(GameEntry { path: name, offset, size });
            }
        }
    } else {
        let mut rec = [0u8; 16];
        for _ in 0..count {
            file.read_exact(&mut rec)?;
            let offset = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as u64;
            let size = u32::from_le_bytes(rec[4..8].try_into().unwrap()) as u64;
            let name = String::from_utf8_lossy(&rec[8..16])
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                entries.push(GameEntry { path: name, offset, size });
            }
        }
    }
    Ok(entries)
}

fn read_pak_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"PACK" {
        return Err(BucketError::InvalidArchive {
            format: "pak".into(),
            message: "Invalid Quake PACK header".into(),
        });
    }
    let dir_off = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as u64;
    let dir_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let count = dir_len / 64;
    file.seek(SeekFrom::Start(dir_off))?;

    let mut entries = Vec::with_capacity(count);
    let mut rec = [0u8; 64];
    for _ in 0..count {
        file.read_exact(&mut rec)?;
        let name = String::from_utf8_lossy(&rec[0..56])
            .trim_end_matches('\0')
            .to_string();
        let offset = u32::from_le_bytes(rec[56..60].try_into().unwrap()) as u64;
        let size = u32::from_le_bytes(rec[60..64].try_into().unwrap()) as u64;
        if !name.is_empty() {
            entries.push(GameEntry { path: name, offset, size });
        }
    }
    Ok(entries)
}

fn read_cstr(file: &mut File) -> Result<String> {
    let mut bytes = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if file.read(&mut b)? == 0 || b[0] == 0 {
            break;
        }
        bytes.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

fn read_vpk_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"\x34\x12\xAA\x55" {
        return Err(BucketError::InvalidArchive {
            format: "vpk".into(),
            message: "Invalid Valve VPK signature".into(),
        });
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let tree_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    let header_len = if version >= 2 { 28u64 } else { 12u64 };
    file.seek(SeekFrom::Start(header_len))?;
    let data_base = header_len + tree_size;

    let mut entries = Vec::new();
    loop {
        let ext = read_cstr(file)?;
        if ext.is_empty() {
            break;
        }
        loop {
            let dir = read_cstr(file)?;
            if dir.is_empty() {
                break;
            }
            loop {
                let name = read_cstr(file)?;
                if name.is_empty() {
                    break;
                }
                let mut meta = [0u8; 18];
                file.read_exact(&mut meta)?;
                let preload = u16::from_le_bytes(meta[4..6].try_into().unwrap()) as u64;
                let arc_idx = u16::from_le_bytes(meta[6..8].try_into().unwrap());
                let entry_off = u32::from_le_bytes(meta[8..12].try_into().unwrap()) as u64;
                let entry_len = u32::from_le_bytes(meta[12..16].try_into().unwrap()) as u64;
                if preload > 0 {
                    file.seek(SeekFrom::Current(preload as i64))?;
                }
                if arc_idx == 0x7FFF {
                    let full = if dir == " " {
                        format!("{name}.{ext}")
                    } else {
                        format!("{dir}/{name}.{ext}")
                    };
                    entries.push(GameEntry {
                        path: full,
                        offset: data_base + entry_off,
                        size: entry_len,
                    });
                }
            }
        }
    }
    Ok(entries)
}

fn read_bsa_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 36];
    file.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"BSA\0" {
        return Err(BucketError::InvalidArchive {
            format: "bsa".into(),
            message: "Invalid Bethesda BSA header".into(),
        });
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let dir_offset = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    let folder_count = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let file_count = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as usize;
    let total_folder_name_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;

    file.seek(SeekFrom::Start(dir_offset))?;
    let folder_rec_size = if version >= 105 { 24 } else { 16 };
    let mut folder_recs = Vec::with_capacity(folder_count);
    let mut buf = vec![0u8; folder_rec_size];
    for _ in 0..folder_count {
        file.read_exact(&mut buf)?;
        let count = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
        folder_recs.push(count);
    }

    let mut entries = Vec::with_capacity(file_count);
    let mut f_rec = [0u8; 16];
    for count in folder_recs {
        let mut nlen_b = [0u8; 1];
        file.read_exact(&mut nlen_b)?;
        let nlen = nlen_b[0] as usize;
        let mut folder_name_b = vec![0u8; nlen];
        file.read_exact(&mut folder_name_b)?;
        let folder_name = String::from_utf8_lossy(&folder_name_b)
            .trim_end_matches('\0')
            .replace('\\', "/");

        for _ in 0..count {
            file.read_exact(&mut f_rec)?;
            let size = (u32::from_le_bytes(f_rec[8..12].try_into().unwrap()) & 0x3FFF_FFFF) as u64;
            let offset = u32::from_le_bytes(f_rec[12..16].try_into().unwrap()) as u64;
            entries.push(GameEntry {
                path: format!("{folder_name}/file_{offset:08x}.bin"),
                offset,
                size,
            });
        }
    }
    let _ = total_folder_name_len;
    Ok(entries)
}

fn read_grf_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 46];
    file.read_exact(&mut hdr)?;
    if &hdr[0..15] != b"Master of Magic" {
        return Err(BucketError::InvalidArchive {
            format: "grf".into(),
            message: "Invalid Gravity GRF header".into(),
        });
    }
    let table_offset = u32::from_le_bytes(hdr[30..34].try_into().unwrap()) as u64 + 46;
    let file_count = u32::from_le_bytes(hdr[38..42].try_into().unwrap())
        .saturating_sub(u32::from_le_bytes(hdr[34..38].try_into().unwrap()))
        .saturating_sub(7) as usize;
    let version = u32::from_le_bytes(hdr[42..46].try_into().unwrap());
    if version < 0x200 {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(table_offset))?;
    let mut tbl_hdr = [0u8; 8];
    file.read_exact(&mut tbl_hdr)?;
    let c_size = u32::from_le_bytes(tbl_hdr[0..4].try_into().unwrap()) as usize;
    let _u_size = u32::from_le_bytes(tbl_hdr[4..8].try_into().unwrap()) as usize;
    let mut c_buf = vec![0u8; c_size];
    file.read_exact(&mut c_buf)?;

    let mut dec = flate2::read::ZlibDecoder::new(&c_buf[..]);
    let mut table = Vec::new();
    dec.read_to_end(&mut table)?;

    let mut entries = Vec::with_capacity(file_count);
    let mut pos = 0usize;
    while pos < table.len() && entries.len() < file_count {
        let Some(nul) = table[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&table[pos..pos + nul]).replace('\\', "/");
        pos += nul + 1;
        if pos + 17 > table.len() {
            break;
        }
        let size = u32::from_le_bytes(table[pos + 8..pos + 12].try_into().unwrap()) as u64;
        let offset = u32::from_le_bytes(table[pos + 13..pos + 17].try_into().unwrap()) as u64 + 46;
        pos += 17;
        entries.push(GameEntry {
            path: name,
            offset,
            size,
        });
    }
    Ok(entries)
}

fn read_mpq_entries(file: &mut File) -> Result<Vec<GameEntry>> {
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"MPQ\x1A" {
        return Err(BucketError::InvalidArchive {
            format: "mpq".into(),
            message: "Invalid Blizzard MPQ header".into(),
        });
    }
    let block_offset = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as u64;
    let block_count = u32::from_le_bytes(hdr[28..32].try_into().unwrap()) as usize;
    let file_len = file.metadata()?.len();
    let table_bytes = (block_count as u64).saturating_mul(16);
    if block_count > 0 && block_offset + table_bytes <= file_len {
        file.seek(SeekFrom::Start(block_offset))?;
        let mut raw_tbl = vec![0u8; table_bytes as usize];
        file.read_exact(&mut raw_tbl)?;
        let mut entries = Vec::with_capacity(block_count);
        for i in 0..block_count {
            let rec = &raw_tbl[i * 16..(i + 1) * 16];
            let foff = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as u64;
            let csz = u32::from_le_bytes(rec[4..8].try_into().unwrap()) as u64;
            let fsz = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as u64;
            let flags = u32::from_le_bytes(rec[12..16].try_into().unwrap());
            let valid_unencrypted = (flags & 0x8000_0000) != 0 && foff + csz <= file_len;
            entries.push(GameEntry {
                path: format!("block_{i:04}.bin"),
                offset: if valid_unencrypted { foff } else { block_offset },
                size: if valid_unencrypted { csz.max(fsz).min(csz) } else { 0 },
            });
        }
        return Ok(entries);
    }
    Ok((0..block_count)
        .map(|i| GameEntry {
            path: format!("block_{i:04}.bin"),
            offset: block_offset,
            size: 0,
        })
        .collect())
}

fn read_entries_for(path: &Path, desc: &FormatDescriptor) -> Result<Vec<GameEntry>> {
    let mut file = File::open(path)?;
    match desc.id.0.as_str() {
        "wad" => read_wad_entries(&mut file),
        "pak_game" => read_pak_entries(&mut file),
        "vpk" => read_vpk_entries(&mut file),
        "bsa" => read_bsa_entries(&mut file),
        "grf" => read_grf_entries(&mut file),
        "mpq" => read_mpq_entries(&mut file),
        other => Err(BucketError::UnknownFormatId(other.to_string())),
    }
}

impl ArchiveBackend for GameArchiveBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let items = read_entries_for(archive_path, desc)?;
        Ok(items
            .into_iter()
            .map(|i| ArchiveEntry {
                path: i.path,
                kind: EntryKind::File,
                size: i.size,
                compressed_size: Some(i.size),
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
        let items = read_entries_for(archive_path, desc)?;
        let mut file = File::open(archive_path)?;
        let mut count = 0usize;

        for item in items {
            if !opts.should_extract(&item.path) {
                continue;
            }
            let rel = sanitize_entry_path(&item.path)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            file.seek(SeekFrom::Start(item.offset))?;
            let mut buf = vec![0u8; item.size as usize];
            file.read_exact(&mut buf)?;
            let mut out = BufWriter::new(File::create(&out_path)?);
            out.write_all(&buf)?;
            count += 1;
        }
        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        _opts: &CreateOptions,
    ) -> Result<usize> {
        let items = collect_input_paths(inputs)?;
        match desc.id.0.as_str() {
            "wad" => {
                let mut payload = Vec::new();
                let mut dir = Vec::new();
                let mut count = 0usize;
                for (disk_path, archive_name) in items {
                    if disk_path.is_dir() {
                        continue;
                    }
                    let data = std::fs::read(&disk_path)?;
                    let offset = (12 + payload.len()) as u32;
                    let size = data.len() as u32;
                    payload.extend_from_slice(&data);
                    let mut name_buf = [0u8; 8];
                    let stem = disk_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&archive_name);
                    let bytes = stem.as_bytes();
                    let n = bytes.len().min(8);
                    name_buf[..n].copy_from_slice(&bytes[..n]);
                    dir.push((offset, size, name_buf));
                    count += 1;
                }
                let dir_offset = (12 + payload.len()) as u32;
                let mut out = BufWriter::new(File::create(archive_path)?);
                out.write_all(b"PWAD")?;
                out.write_all(&(count as u32).to_le_bytes())?;
                out.write_all(&dir_offset.to_le_bytes())?;
                out.write_all(&payload)?;
                for (off, sz, name_buf) in dir {
                    out.write_all(&off.to_le_bytes())?;
                    out.write_all(&sz.to_le_bytes())?;
                    out.write_all(&name_buf)?;
                }
                out.flush()?;
                Ok(count)
            }
            "pak_game" => {
                let mut payload = Vec::new();
                let mut dir = Vec::new();
                let mut count = 0usize;
                for (disk_path, archive_name) in items {
                    if disk_path.is_dir() {
                        continue;
                    }
                    let data = std::fs::read(&disk_path)?;
                    let offset = (12 + payload.len()) as u32;
                    let size = data.len() as u32;
                    payload.extend_from_slice(&data);
                    let mut name_buf = [0u8; 56];
                    let bytes = archive_name.as_bytes();
                    let n = bytes.len().min(55);
                    name_buf[..n].copy_from_slice(&bytes[..n]);
                    dir.push((name_buf, offset, size));
                    count += 1;
                }
                let dir_offset = (12 + payload.len()) as u32;
                let dir_size = (count * 64) as u32;
                let mut out = BufWriter::new(File::create(archive_path)?);
                out.write_all(b"PACK")?;
                out.write_all(&dir_offset.to_le_bytes())?;
                out.write_all(&dir_size.to_le_bytes())?;
                out.write_all(&payload)?;
                for (name_buf, off, sz) in dir {
                    out.write_all(&name_buf)?;
                    out.write_all(&off.to_le_bytes())?;
                    out.write_all(&sz.to_le_bytes())?;
                }
                out.flush()?;
                Ok(count)
            }
            _ => Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "create",
            }),
        }
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
