use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;

pub struct SfxBackend;

enum SfxKind {
    Zip(u64),
    SevenZ(u64),
    Nsis(u64),
    Inno(u64),
}

fn find_sfx_offset(path: &Path) -> Result<SfxKind> {
    let mut file = File::open(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    if let Some(pos) = data.windows(4).position(|w| w == b"PK\x03\x04") {
        return Ok(SfxKind::Zip(pos as u64));
    }
    if let Some(pos) = data.windows(6).position(|w| w == b"7z\xBC\xAF\x27\x1C") {
        return Ok(SfxKind::SevenZ(pos as u64));
    }
    if let Some(pos) = data.windows(16).position(|w| w == b"\xEF\xBE\xAD\xDENullsoftInst") {
        return Ok(SfxKind::Nsis(pos as u64));
    }
    if let Some(pos) = data.windows(15).position(|w| w == b"Inno Setup Data") {
        return Ok(SfxKind::Inno(pos as u64));
    }
    Err(BucketError::InvalidArchive {
        format: "sfx".into(),
        message: "No embedded ZIP, 7-Zip, NSIS, or Inno SFX payload found in executable".into(),
    })
}

impl ArchiveBackend for SfxBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        match find_sfx_offset(archive_path)? {
            SfxKind::Zip(offset) => {
                let mut file = File::open(archive_path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut archive = ZipArchive::new(file).map_err(|e| BucketError::InvalidArchive {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
                let mut entries = Vec::with_capacity(archive.len());
                for i in 0..archive.len() {
                    let entry = archive.by_index(i).map_err(|e| BucketError::InvalidArchive {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                    entries.push(ArchiveEntry {
                        path: entry.name().to_string(),
                        kind: if entry.is_dir() {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        size: entry.size(),
                        compressed_size: Some(entry.compressed_size()),
                        modified: None,
                        mode: entry.unix_mode(),
                        crc32: Some(entry.crc32()),
                    });
                }
                Ok(entries)
            }
            SfxKind::SevenZ(offset) => {
                let mut file = File::open(archive_path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut payload = Vec::new();
                file.read_to_end(&mut payload)?;
                let reader = sevenz_rust2::SevenZReader::new(
                    Cursor::new(payload),
                    sevenz_rust2::Password::empty(),
                )
                .map_err(|e| BucketError::InvalidArchive {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
                Ok(reader
                    .archive()
                    .files
                    .iter()
                    .map(|f| ArchiveEntry {
                        path: f.name.clone(),
                        kind: if f.is_directory {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        size: f.size,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: if f.has_crc { Some(f.crc as u32) } else { None },
                    })
                    .collect())
            }
            SfxKind::Nsis(offset) | SfxKind::Inno(offset) => {
                let total = std::fs::metadata(archive_path)?.len();
                let kind = find_sfx_offset(archive_path)?;
                if matches!(kind, SfxKind::Nsis(_)) {
                    let mut file = File::open(archive_path)?;
                    file.seek(SeekFrom::Start(offset))?;
                    let mut payload = Vec::new();
                    if file.read_to_end(&mut payload).is_ok()
                        && let Some(files) = try_unpack_nsis(&payload) {
                            return Ok(files
                                .into_iter()
                                .map(|(path, data)| ArchiveEntry {
                                    path,
                                    kind: EntryKind::File,
                                    size: data.len() as u64,
                                    compressed_size: None,
                                    modified: None,
                                    mode: None,
                                    crc32: None,
                                })
                                .collect());
                        }
                }
                let name = match kind {
                    SfxKind::Nsis(_) => "nsis_payload.bin",
                    _ => "inno_payload.bin",
                };
                Ok(vec![ArchiveEntry {
                    path: name.into(),
                    kind: EntryKind::File,
                    size: total.saturating_sub(offset),
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
        }
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        match find_sfx_offset(archive_path)? {
            SfxKind::Zip(offset) => {
                let mut file = File::open(archive_path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut archive = ZipArchive::new(file).map_err(|e| BucketError::InvalidArchive {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
                let mut count = 0usize;
                for i in 0..archive.len() {
                    let mut entry = archive.by_index(i).map_err(|e| BucketError::InvalidArchive {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                    if !opts.should_extract(entry.name()) {
                        continue;
                    }
                    let rel = sanitize_entry_path(entry.name())?;
                    if rel.as_os_str().is_empty() {
                        continue;
                    }
                    let out_path = dest_dir.join(&rel);
                    if entry.is_dir() {
                        std::fs::create_dir_all(&out_path)?;
                    } else {
                        if out_path.exists() && !opts.overwrite {
                            return Err(BucketError::AlreadyExists(out_path));
                        }
                        if let Some(parent) = out_path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let mut out = BufWriter::new(File::create(&out_path)?);
                        std::io::copy(&mut entry, &mut out)?;
                    }
                    count += 1;
                }
                Ok(count)
            }
            SfxKind::SevenZ(offset) => {
                let mut file = File::open(archive_path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut payload = Vec::new();
                file.read_to_end(&mut payload)?;
                let pw = opts
                    .password
                    .as_deref()
                    .map(sevenz_rust2::Password::from)
                    .unwrap_or_else(sevenz_rust2::Password::empty);
                let mut reader = sevenz_rust2::SevenZReader::new(Cursor::new(payload), pw)
                    .map_err(|e| BucketError::InvalidArchive {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                let mut count = 0usize;
                reader
                    .for_each_entries(|entry, data_reader| {
                        if !opts.should_extract(&entry.name) {
                            return Ok(true);
                        }
                        let rel = sanitize_entry_path(&entry.name)
                            .map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                        if rel.as_os_str().is_empty() {
                            return Ok(true);
                        }
                        let out_path = dest_dir.join(&rel);
                        if entry.is_directory {
                            std::fs::create_dir_all(&out_path)?;
                        } else {
                            if let Some(parent) = out_path.parent() {
                                std::fs::create_dir_all(parent)?;
                            }
                            let mut out = File::create(&out_path)?;
                            std::io::copy(data_reader, &mut out)?;
                        }
                        count += 1;
                        Ok(true)
                    })
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                Ok(count)
            }
            SfxKind::Nsis(offset) | SfxKind::Inno(offset) => {
                let name = match find_sfx_offset(archive_path)? {
                    SfxKind::Nsis(_) => "nsis_payload.bin",
                    _ => "inno_payload.bin",
                };
                if !opts.should_extract(name) {
                    return Ok(0);
                }
                let out_path = dest_dir.join(name);
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                let mut file = File::open(archive_path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut payload = Vec::new();
                file.read_to_end(&mut payload)?;

                if name == "nsis_payload.bin"
                    && let Some(files) = try_unpack_nsis(&payload) {
                        let mut extracted = 0usize;
                        for (fname, fdata) in files {
                            if !opts.should_extract(&fname) {
                                continue;
                            }
                            let out = dest_dir.join(&fname);
                            if let Some(p) = out.parent() {
                                std::fs::create_dir_all(p)?;
                            }
                            if out.exists() && !opts.overwrite {
                                return Err(BucketError::AlreadyExists(out));
                            }
                            std::fs::write(out, &fdata)?;
                            extracted += 1;
                        }
                        return Ok(extracted);
                    }
                if name == "inno_payload.bin" && payload.len() > 64 {
                    // Scan for Zlib (0x78 0x9C / 0x78 0xDA) stream inside Inno Setup data
                    if let Some(zpos) = payload[64..]
                        .windows(2)
                        .position(|w| w == [0x78, 0x9C] || w == [0x78, 0xDA])
                    {
                        let mut dec = flate2::read::ZlibDecoder::new(&payload[64 + zpos..]);
                        let mut out_buf = Vec::new();
                        if dec.read_to_end(&mut out_buf).is_ok() && !out_buf.is_empty() {
                            std::fs::write(&out_path, &out_buf)?;
                            return Ok(1);
                        }
                    }
                }
                std::fs::write(&out_path, payload)?;
                Ok(1)
            }
        }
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
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}

fn try_unpack_nsis(payload: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if payload.len() < 32 || &payload[8..20] != b"NullsoftInst" {
        return None;
    }
    let header_size = u32::from_le_bytes(payload[20..24].try_into().ok()?) as usize;
    let body = &payload[28..];
    if body.is_empty() {
        return None;
    }

    // Try solid stream decompression (LZMA props=0x5D, Deflate, or raw uncompressed)
    let mut decompressed = Vec::new();
    if body.len() > 13 && body[0] == 0x5D
        && let Ok(stream) = liblzma::stream::Stream::new_lzma_decoder(u64::MAX) {
            let mut dec = liblzma::read::XzDecoder::new_stream(body, stream);
            let _ = dec.read_to_end(&mut decompressed);
        }
    if decompressed.is_empty() {
        let mut dec = flate2::read::DeflateDecoder::new(body);
        if dec.read_to_end(&mut decompressed).is_err() || decompressed.len() < header_size {
            decompressed.clear();
        }
    }
    let stream: &[u8] = if !decompressed.is_empty() {
        &decompressed
    } else {
        body
    };

    if header_size < 68 || stream.len() <= header_size {
        return None;
    }
    // CommonHeader: flags(4) + 8 blocks*(offset:4, num:4) = 68 bytes.
    // blocks[2] = EW_ENTRIES (offset at 4 + 2*8 = 20, num at 24)
    // blocks[3] = EW_STRINGS (offset at 4 + 3*8 = 28)
    let entries_off = u32::from_le_bytes(stream[20..24].try_into().ok()?) as usize;
    let entries_num = u32::from_le_bytes(stream[24..28].try_into().ok()?) as usize;
    let strings_off = u32::from_le_bytes(stream[28..32].try_into().ok()?) as usize;
    let data_base = header_size;

    let mut files = Vec::new();
    // Parse EW_ENTRIES (28 bytes each: which(4), offsets[6](24)) for EW_EXTRACTFILE (which == 20)
    if entries_off < header_size && strings_off < header_size && entries_num > 0 && entries_num < 10_000 {
        for i in 0..entries_num {
            let eoff = entries_off + i * 28;
            if eoff + 28 > header_size {
                break;
            }
            let which = u32::from_le_bytes(stream[eoff..eoff + 4].try_into().ok()?);
            if which == 20 {
                // EW_EXTRACTFILE: offsets[1] = filename string idx, offsets[2] = file data offset
                let str_idx = u32::from_le_bytes(stream[eoff + 8..eoff + 12].try_into().ok()?) as usize;
                let file_off = u32::from_le_bytes(stream[eoff + 12..eoff + 16].try_into().ok()?) as usize;
                let raw_name = if strings_off + str_idx < header_size {
                    let s = &stream[strings_off + str_idx..header_size];
                    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                    String::from_utf8_lossy(&s[..end])
                        .trim_start_matches('$')
                        .replace('\\', "/")
                } else {
                    format!("file_{i:04}.bin")
                };
                let abs = data_base + file_off;
                if abs + 4 <= stream.len() {
                    let flen = (u32::from_le_bytes(stream[abs..abs + 4].try_into().ok()?) & 0x7FFF_FFFF) as usize;
                    let end = (abs + 4 + flen).min(stream.len());
                    let clean = if raw_name.is_empty() {
                        format!("file_{i:04}.bin")
                    } else {
                        raw_name
                    };
                    files.push((clean, stream[abs + 4..end].to_vec()));
                }
            }
        }
    }

    if files.is_empty() && !decompressed.is_empty() {
        files.push(("nsis_decompressed.bin".into(), decompressed));
    }
    if files.is_empty() {
        None
    } else {
        Some(files)
    }
}
