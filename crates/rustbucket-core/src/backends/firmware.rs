use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use flate2::read::ZlibDecoder;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct FirmwareBackend;

fn read_header(path: &Path, max_bytes: usize) -> Result<(u64, Vec<u8>)> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    let take = (total as usize).min(max_bytes);
    let mut buf = vec![0u8; take];
    f.read_exact(&mut buf)?;
    Ok((total, buf))
}

fn read_header_and_tail(path: &Path, head_len: usize, tail_len: usize) -> Result<(u64, Vec<u8>, Vec<u8>)> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    let h_take = (total as usize).min(head_len);
    let mut head = vec![0u8; h_take];
    f.read_exact(&mut head)?;
    let t_take = (total as usize).min(tail_len);
    let mut tail = vec![0u8; t_take];
    if t_take > 0 {
        f.seek(SeekFrom::End(-(t_take as i64)))?;
        f.read_exact(&mut tail)?;
    }
    Ok((total, head, tail))
}

fn stream_slice_to_file(src: &Path, offset: u64, len: u64, dst: &Path) -> Result<()> {
    let mut reader = BufReader::new(File::open(src)?);
    let total = reader.get_ref().metadata()?.len();
    let clamped_off = offset.min(total);
    let clamped_len = len.min(total.saturating_sub(clamped_off));
    reader.seek(SeekFrom::Start(clamped_off))?;
    let mut writer = BufWriter::new(File::create(dst)?);
    std::io::copy(&mut reader.take(clamped_len), &mut writer)?;
    writer.flush()?;
    Ok(())
}

fn simg_unpacked_size(data: &[u8]) -> Result<u64> {
    if data.len() < 28 || u32::from_le_bytes(data[0..4].try_into().unwrap()) != 0xED26_FF3A {
        return Err(BucketError::InvalidArchive {
            format: "simg".into(),
            message: "Invalid Android sparse image magic".into(),
        });
    }
    let blk_sz = u32::from_le_bytes(data[12..16].try_into().unwrap()) as u64;
    let total_blks = u32::from_le_bytes(data[16..20].try_into().unwrap()) as u64;
    Ok(blk_sz * total_blks)
}

fn expand_simg(data: &[u8], out_path: &Path) -> Result<()> {
    let _ = simg_unpacked_size(data)?;
    let file_hdr_sz = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
    let chunk_hdr_sz = u16::from_le_bytes(data[10..12].try_into().unwrap()) as usize;
    let blk_sz = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let total_chunks = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;

    let mut pos = file_hdr_sz;
    let mut out = BufWriter::new(File::create(out_path)?);
    let zeros = vec![0u8; blk_sz];

    for _ in 0..total_chunks {
        if pos + chunk_hdr_sz > data.len() {
            break;
        }
        let chunk_type = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
        let chunk_blks = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let total_sz = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let payload_start = pos + chunk_hdr_sz;
        let payload_len = total_sz.saturating_sub(chunk_hdr_sz);

        match chunk_type {
            0xCAC1 => {
                // RAW
                let end = (payload_start + payload_len).min(data.len());
                out.write_all(&data[payload_start..end])?;
            }
            0xCAC2 => {
                // FILL
                if payload_start + 4 <= data.len() {
                    let pattern = &data[payload_start..payload_start + 4];
                    let fill_blk: Vec<u8> = pattern.iter().copied().cycle().take(blk_sz).collect();
                    for _ in 0..chunk_blks {
                        out.write_all(&fill_blk)?;
                    }
                }
            }
            0xCAC3 | 0xCAC4 => {
                // DONT_CARE / CRC32
                for _ in 0..chunk_blks {
                    out.write_all(&zeros)?;
                }
            }
            _ => {}
        }
        pos += total_sz;
    }
    out.flush()?;
    Ok(())
}

fn decompress_swf(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 8 {
        return Err(BucketError::InvalidArchive {
            format: "swf".into(),
            message: "SWF file too short".into(),
        });
    }
    let mut out = Vec::new();
    match &data[0..3] {
        b"FWS" => return Ok(data.to_vec()),
        b"CWS" => {
            out.extend_from_slice(b"FWS");
            out.extend_from_slice(&data[3..8]);
            let mut dec = ZlibDecoder::new(&data[8..]);
            dec.read_to_end(&mut out)?;
        }
        b"ZWS" => {
            out.extend_from_slice(b"FWS");
            out.extend_from_slice(&data[3..8]);
            if data.len() < 17 {
                return Err(BucketError::InvalidArchive {
                    format: "swf".into(),
                    message: "Truncated ZWS SWF header".into(),
                });
            }
            let mut dec = liblzma::read::XzDecoder::new_stream(
                &data[12..],
                liblzma::stream::Stream::new_lzma_decoder(u64::MAX).map_err(|e| {
                    BucketError::Backend {
                        format: "swf".into(),
                        message: e.to_string(),
                    }
                })?,
            );
            dec.read_to_end(&mut out)?;
        }
        _ => {
            return Err(BucketError::InvalidArchive {
                format: "swf".into(),
                message: "Unknown SWF magic".into(),
            });
        }
    }
    Ok(out)
}

fn parse_shar(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if (line.starts_with("cat <<") || line.starts_with("sed ")) && line.contains('>') {
            let delim = line
                .split("<<")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("EOF")
                .trim_matches(|c| c == '\'' || c == '"');
            let fname = line
                .rsplit('>')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_string();
            let strip_x = line.contains("s/^X//");
            i += 1;
            let mut content = String::new();
            while i < lines.len() && lines[i].trim_end_matches('\r') != delim {
                let mut l = lines[i].trim_end_matches('\r');
                if strip_x {
                    l = l.strip_prefix('X').unwrap_or(l);
                }
                content.push_str(l);
                content.push('\n');
                i += 1;
            }
            if !fname.is_empty() {
                files.push((fname, content.into_bytes()));
            }
        }
        i += 1;
    }
    files
}

impl ArchiveBackend for FirmwareBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let stem = archive_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("payload");
        match desc.id.0.as_str() {
            "simg" => {
                let (file_len, data) = read_header(archive_path, 32)?;
                let sz = simg_unpacked_size(&data)?;
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}.img"),
                    kind: EntryKind::File,
                    size: sz,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "swf" => {
                let data = std::fs::read(archive_path)?;
                let dec = decompress_swf(&data)?;
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}_uncompressed.swf"),
                    kind: EntryKind::File,
                    size: dec.len() as u64,
                    compressed_size: Some(data.len() as u64),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "shar" => {
                let text = std::fs::read_to_string(archive_path)?;
                Ok(parse_shar(&text)
                    .into_iter()
                    .map(|(name, bytes)| ArchiveEntry {
                        path: name,
                        kind: EntryKind::File,
                        size: bytes.len() as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    })
                    .collect())
            }
            "uimage" => {
                let (file_len, data) = read_header(archive_path, 64)?;
                if data.len() < 64 || &data[0..4] != b"\x27\x05\x19\x56" {
                    return Err(BucketError::InvalidArchive {
                        format: "uimage".into(),
                        message: "Invalid U-Boot uImage magic".into(),
                    });
                }
                let size = u32::from_be_bytes(data[12..16].try_into().unwrap()) as u64;
                let name = String::from_utf8_lossy(&data[32..64])
                    .trim_end_matches('\0')
                    .to_string();
                let entry_name = if name.is_empty() {
                    format!("{stem}.bin")
                } else {
                    format!("{name}.bin")
                };
                Ok(vec![ArchiveEntry {
                    path: entry_name,
                    kind: EntryKind::File,
                    size,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "macbin" => {
                let (file_len, data) = read_header(archive_path, 128)?;
                if data.len() < 128 || data[0] != 0 || data[74] != 0 || data[1] == 0 || data[1] > 63 {
                    return Err(BucketError::InvalidArchive {
                        format: "macbin".into(),
                        message: "Invalid MacBinary header".into(),
                    });
                }
                let nlen = data[1] as usize;
                let name = String::from_utf8_lossy(&data[2..2 + nlen]).to_string();
                let data_len = u32::from_be_bytes(data[83..87].try_into().unwrap()) as u64;
                Ok(vec![ArchiveEntry {
                    path: name,
                    kind: EntryKind::File,
                    size: data_len,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "sit" => {
                let data = std::fs::read(archive_path)?;
                if data.len() >= 22 && &data[0..4] == b"SIT!" {
                    let count = u16::from_be_bytes([data[4], data[5]]) as usize;
                    let mut entries = Vec::new();
                    let mut pos = 22usize;
                    for _ in 0..count {
                        if pos + 112 > data.len() {
                            break;
                        }
                        let nlen = (data[pos + 2] as usize).min(63);
                        let name = String::from_utf8_lossy(&data[pos + 3..pos + 3 + nlen]).to_string();
                        let data_len = u32::from_be_bytes(data[pos + 84..pos + 88].try_into().unwrap()) as u64;
                        let data_comp = u32::from_be_bytes(data[pos + 88..pos + 92].try_into().unwrap()) as usize;
                        let rsrc_comp = u32::from_be_bytes(data[pos + 92..pos + 96].try_into().unwrap()) as usize;
                        if !name.is_empty() {
                            entries.push(ArchiveEntry {
                                path: name,
                                kind: EntryKind::File,
                                size: data_len,
                                compressed_size: Some(data_comp as u64),
                                modified: None,
                                mode: None,
                                crc32: None,
                            });
                        }
                        pos = pos.saturating_add(112 + rsrc_comp + data_comp);
                    }
                    return Ok(entries);
                }
                if data.starts_with(b"StuffIt") {
                    return Ok(vec![ArchiveEntry {
                        path: format!("{stem}.sit_payload"),
                        kind: EntryKind::File,
                        size: data.len() as u64,
                        compressed_size: Some(data.len() as u64),
                        modified: None,
                        mode: None,
                        crc32: None,
                    }]);
                }
                Err(BucketError::InvalidArchive {
                    format: "sit".into(),
                    message: "Invalid StuffIt archive header".into(),
                })
            }
            "cpt" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 8 || data[0] != 0x01 {
                    return Err(BucketError::InvalidArchive {
                        format: "cpt".into(),
                        message: "Invalid Compact Pro header".into(),
                    });
                }
                let dir_off = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
                if dir_off + 7 > data.len() {
                    return Err(BucketError::InvalidArchive {
                        format: "cpt".into(),
                        message: "Truncated Compact Pro directory".into(),
                    });
                }
                let num_entries = u16::from_be_bytes([data[dir_off + 4], data[dir_off + 5]]) as usize;
                let comment_len = data[dir_off + 6] as usize;
                let mut pos = dir_off + 7 + comment_len;
                let mut entries = Vec::new();
                for _ in 0..num_entries {
                    if pos >= data.len() {
                        break;
                    }
                    let raw_len = data[pos];
                    let is_dir = (raw_len & 0x80) != 0;
                    let nlen = (raw_len & 0x3F) as usize;
                    pos += 1;
                    if pos + nlen > data.len() {
                        break;
                    }
                    let name = String::from_utf8_lossy(&data[pos..pos + nlen]).to_string();
                    pos += nlen;
                    if is_dir {
                        pos = pos.saturating_add(2);
                        continue;
                    }
                    if pos + 45 > data.len() {
                        break;
                    }
                    let data_len = u32::from_be_bytes(data[pos + 33..pos + 37].try_into().unwrap()) as u64;
                    let data_comp = u32::from_be_bytes(data[pos + 41..pos + 45].try_into().unwrap()) as u64;
                    pos += 45;
                    if !name.is_empty() {
                        entries.push(ArchiveEntry {
                            path: name,
                            kind: EntryKind::File,
                            size: data_len,
                            compressed_size: Some(data_comp),
                            modified: None,
                            mode: None,
                            crc32: None,
                        });
                    }
                }
                Ok(entries)
            }
            "bootimg" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 64 || &data[0..8] != b"ANDROID!" {
                    return Err(BucketError::InvalidArchive {
                        format: "bootimg".into(),
                        message: "Invalid Android boot image magic".into(),
                    });
                }
                let kernel_sz = u32::from_le_bytes(data[8..12].try_into().unwrap()) as u64;
                let ramdisk_sz = u32::from_le_bytes(data[16..20].try_into().unwrap()) as u64;
                let second_sz = u32::from_le_bytes(data[24..28].try_into().unwrap()) as u64;
                let mut entries = Vec::new();
                if kernel_sz > 0 {
                    entries.push(ArchiveEntry {
                        path: "kernel.img".into(),
                        kind: EntryKind::File,
                        size: kernel_sz,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    });
                }
                if ramdisk_sz > 0 {
                    entries.push(ArchiveEntry {
                        path: "ramdisk.cpio.gz".into(),
                        kind: EntryKind::File,
                        size: ramdisk_sz,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    });
                }
                if second_sz > 0 {
                    entries.push(ArchiveEntry {
                        path: "second.bin".into(),
                        kind: EntryKind::File,
                        size: second_sz,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    });
                }
                Ok(entries)
            }
            "par2" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 64 || &data[0..8] != b"PAR2\0PKT" {
                    return Err(BucketError::InvalidArchive {
                        format: "par2".into(),
                        message: "Invalid PAR2 packet magic".into(),
                    });
                }
                let mut entries = Vec::new();
                let mut pos = 0usize;
                let mut idx = 0usize;
                while pos + 64 <= data.len() && &data[pos..pos + 8] == b"PAR2\0PKT" {
                    let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
                    if pkt_len < 64 || pos + pkt_len > data.len() {
                        break;
                    }
                    let ptype = String::from_utf8_lossy(&data[pos + 48..pos + 64])
                        .replace('\0', "_")
                        .trim_matches('_')
                        .replace(' ', "_")
                        .replace('.', "");
                    entries.push(ArchiveEntry {
                        path: format!("packet_{idx:03}_{ptype}.bin"),
                        kind: EntryKind::File,
                        size: pkt_len.saturating_sub(64) as u64,
                        compressed_size: Some(pkt_len as u64),
                        modified: None,
                        mode: None,
                        crc32: None,
                    });
                    pos += pkt_len;
                    idx += 1;
                }
                Ok(entries)
            }
            "bkf" => {
                let (file_len, data) = read_header(archive_path, 52)?;
                if data.len() < 52 || &data[0..4] != b"TAPE" {
                    return Err(BucketError::InvalidArchive {
                        format: "bkf".into(),
                        message: "Invalid Microsoft Tape Format (.bkf) header".into(),
                    });
                }
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}_tape.bin"),
                    kind: EntryKind::File,
                    size: file_len,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "dar" => {
                let (file_len, data) = read_header(archive_path, 16)?;
                if data.len() < 16 || &data[0..4] != b"\x00\x00\x00\x7B" {
                    return Err(BucketError::InvalidArchive {
                        format: "dar".into(),
                        message: "Invalid DAR slice header".into(),
                    });
                }
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}.dar_slice"),
                    kind: EntryKind::File,
                    size: file_len,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "fw_carve" => {
                let data = std::fs::read(archive_path)?;
                let hits = carve_firmware_signatures(&data);
                if hits.is_empty() {
                    return Err(BucketError::InvalidArchive {
                        format: "fw_carve".into(),
                        message: "No known firmware/archive signatures found".into(),
                    });
                }
                Ok(hits
                    .into_iter()
                    .enumerate()
                    .map(|(i, (off, ext, end))| ArchiveEntry {
                        path: format!("carved_{i:03}_0x{off:06x}.{ext}"),
                        kind: EntryKind::File,
                        size: (end - off) as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    })
                    .collect())
            }
            "npy" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 10 || &data[0..6] != b"\x93NUMPY" {
                    return Err(BucketError::InvalidArchive {
                        format: "npy".into(),
                        message: "Invalid NumPy .npy magic".into(),
                    });
                }
                let hlen = u16::from_le_bytes([data[8], data[9]]) as usize;
                let hdr_end = (10 + hlen).min(data.len());
                Ok(vec![
                    ArchiveEntry {
                        path: "header.txt".into(),
                        kind: EntryKind::File,
                        size: hdr_end.saturating_sub(10) as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                    ArchiveEntry {
                        path: "array.bin".into(),
                        kind: EntryKind::File,
                        size: data.len().saturating_sub(hdr_end) as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                ])
            }
            "fits" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 80 || !data.starts_with(b"SIMPLE  =") {
                    return Err(BucketError::InvalidArchive {
                        format: "fits".into(),
                        message: "Invalid FITS header".into(),
                    });
                }
                let hdr_blocks = data
                    .chunks(2880)
                    .position(|blk| blk.windows(4).any(|w| w == b"END "))
                    .map(|idx| (idx + 1) * 2880)
                    .unwrap_or_else(|| 2880.min(data.len()));
                Ok(vec![
                    ArchiveEntry {
                        path: "header.txt".into(),
                        kind: EntryKind::File,
                        size: hdr_blocks as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                    ArchiveEntry {
                        path: "hdu_data.bin".into(),
                        kind: EntryKind::File,
                        size: data.len().saturating_sub(hdr_blocks) as u64,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                ])
            }
            "hdf5" => {
                let (file_len, data) = read_header(archive_path, 96)?;
                if data.len() < 96 || &data[0..8] != b"\x89HDF\r\n\x1a\n" {
                    return Err(BucketError::InvalidArchive {
                        format: "hdf5".into(),
                        message: "Invalid HDF5 superblock magic".into(),
                    });
                }
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}.hdf5_raw"),
                    kind: EntryKind::File,
                    size: file_len,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "parquet" => {
                let (file_len, head, tail) = read_header_and_tail(archive_path, 4, 8)?;
                if file_len < 12 || head != b"PAR1" || tail.len() < 8 || &tail[4..8] != b"PAR1" {
                    return Err(BucketError::InvalidArchive {
                        format: "parquet".into(),
                        message: "Invalid Apache Parquet PAR1 magic".into(),
                    });
                }
                let flen = u32::from_le_bytes(tail[0..4].try_into().unwrap()) as u64;
                Ok(vec![
                    ArchiveEntry {
                        path: "footer_thrift.bin".into(),
                        kind: EntryKind::File,
                        size: flen,
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                    ArchiveEntry {
                        path: "row_groups.bin".into(),
                        kind: EntryKind::File,
                        size: file_len.saturating_sub(12 + flen),
                        compressed_size: None,
                        modified: None,
                        mode: None,
                        crc32: None,
                    },
                ])
            }
            "avro" => {
                let (file_len, data) = read_header(archive_path, 20)?;
                if data.len() < 20 || &data[0..4] != b"Obj\x01" {
                    return Err(BucketError::InvalidArchive {
                        format: "avro".into(),
                        message: "Invalid Apache Avro OCF magic".into(),
                    });
                }
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}.avro_raw"),
                    kind: EntryKind::File,
                    size: file_len,
                    compressed_size: Some(file_len),
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "rosbag" => {
                let (file_len, data) = read_header(archive_path, 13)?;
                if !data.starts_with(b"#ROSBAG V2.0\n") {
                    return Err(BucketError::InvalidArchive {
                        format: "rosbag".into(),
                        message: "Invalid ROS bag v2.0 header".into(),
                    });
                }
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}.bag_records"),
                    kind: EntryKind::File,
                    size: file_len.saturating_sub(13),
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "orc" => {
                let (file_len, head, tail) = read_header_and_tail(archive_path, 3, 1)?;
                if file_len < 8 || head != b"ORC" || tail.is_empty() {
                    return Err(BucketError::InvalidArchive {
                        format: "orc".into(),
                        message: "Invalid Apache ORC header".into(),
                    });
                }
                let ps_len = tail[0] as u64;
                let ps_ok = ps_len > 0 && ps_len < file_len;
                let body_sz = if ps_ok {
                    file_len - 1 - ps_len
                } else {
                    file_len - 3
                };
                Ok(vec![ArchiveEntry {
                    path: format!("{stem}_stripes.bin"),
                    kind: EntryKind::File,
                    size: body_sz,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            "veeam" => {
                let (file_len, data) = read_header(archive_path, 64)?;
                if file_len < 16 {
                    return Err(BucketError::InvalidArchive {
                        format: "veeam".into(),
                        message: "Veeam file too short".into(),
                    });
                }
                let entry_name = if data.trim_ascii_start().starts_with(b"<") {
                    format!("{stem}.xml")
                } else {
                    format!("{stem}.veeam_raw")
                };
                Ok(vec![ArchiveEntry {
                    path: entry_name,
                    kind: EntryKind::File,
                    size: file_len,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                }])
            }
            other => Err(BucketError::UnknownFormatId(other.to_string())),
        }
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let stem = archive_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("payload");
        match desc.id.0.as_str() {
            "simg" => {
                let name = format!("{stem}.img");
                if !opts.should_extract(&name) {
                    return Ok(0);
                }
                let data = std::fs::read(archive_path)?;
                expand_simg(&data, &dest_dir.join(name))?;
                Ok(1)
            }
            "swf" => {
                let name = format!("{stem}_uncompressed.swf");
                if !opts.should_extract(&name) {
                    return Ok(0);
                }
                let data = std::fs::read(archive_path)?;
                let dec = decompress_swf(&data)?;
                std::fs::write(dest_dir.join(name), dec)?;
                Ok(1)
            }
            "shar" => {
                let text = std::fs::read_to_string(archive_path)?;
                let mut count = 0usize;
                for (name, bytes) in parse_shar(&text) {
                    if !opts.should_extract(&name) {
                        continue;
                    }
                    let rel = sanitize_entry_path(&name)?;
                    let out_path = dest_dir.join(rel);
                    if out_path.exists() && !opts.overwrite {
                        return Err(BucketError::AlreadyExists(out_path));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&out_path, bytes)?;
                    count += 1;
                }
                Ok(count)
            }
            "uimage" => {
                let (_, data) = read_header(archive_path, 64)?;
                if data.len() < 64 || &data[0..4] != b"\x27\x05\x19\x56" {
                    return Err(BucketError::InvalidArchive {
                        format: "uimage".into(),
                        message: "Invalid U-Boot uImage magic".into(),
                    });
                }
                let size = u32::from_be_bytes(data[12..16].try_into().unwrap()) as u64;
                let name = String::from_utf8_lossy(&data[32..64])
                    .trim_end_matches('\0')
                    .to_string();
                let entry_name = if name.is_empty() {
                    format!("{stem}.bin")
                } else {
                    format!("{name}.bin")
                };
                if !opts.should_extract(&entry_name) {
                    return Ok(0);
                }
                let rel = sanitize_entry_path(&entry_name)?;
                stream_slice_to_file(archive_path, 64, size, &dest_dir.join(rel))?;
                Ok(1)
            }
            "macbin" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 128 || data[0] != 0 || data[74] != 0 || data[1] == 0 || data[1] > 63 {
                    return Err(BucketError::InvalidArchive {
                        format: "macbin".into(),
                        message: "Invalid MacBinary header".into(),
                    });
                }
                let nlen = data[1] as usize;
                let name = String::from_utf8_lossy(&data[2..2 + nlen]).to_string();
                if !opts.should_extract(&name) {
                    return Ok(0);
                }
                let data_len = u32::from_be_bytes(data[83..87].try_into().unwrap()) as usize;
                let rel = sanitize_entry_path(&name)?;
                let end = (128 + data_len).min(data.len());
                std::fs::write(dest_dir.join(rel), &data[128..end])?;
                Ok(1)
            }
            "sit" => {
                let data = std::fs::read(archive_path)?;
                if data.len() >= 22 && &data[0..4] == b"SIT!" {
                    let count = u16::from_be_bytes([data[4], data[5]]) as usize;
                    let mut pos = 22usize;
                    let mut extracted = 0usize;
                    for _ in 0..count {
                        if pos + 112 > data.len() {
                            break;
                        }
                        let comp_data = data[pos + 1] & 0x0F;
                        let nlen = (data[pos + 2] as usize).min(63);
                        let name = String::from_utf8_lossy(&data[pos + 3..pos + 3 + nlen]).to_string();
                        let data_comp = u32::from_be_bytes(data[pos + 88..pos + 92].try_into().unwrap()) as usize;
                        let rsrc_comp = u32::from_be_bytes(data[pos + 92..pos + 96].try_into().unwrap()) as usize;
                        let data_start = pos + 112 + rsrc_comp;
                        let data_end = (data_start + data_comp).min(data.len());
                        if !name.is_empty() && comp_data == 0 && opts.should_extract(&name) {
                            let rel = sanitize_entry_path(&name)?;
                            let out = dest_dir.join(rel);
                            if let Some(p) = out.parent() {
                                std::fs::create_dir_all(p)?;
                            }
                            std::fs::write(out, &data[data_start..data_end])?;
                            extracted += 1;
                        }
                        pos = pos.saturating_add(112 + rsrc_comp + data_comp);
                    }
                    return Ok(extracted);
                }
                if data.starts_with(b"StuffIt") {
                    let out_name = format!("{stem}.sit_payload");
                    if opts.should_extract(&out_name) {
                        std::fs::write(dest_dir.join(sanitize_entry_path(&out_name)?), &data)?;
                        return Ok(1);
                    }
                    return Ok(0);
                }
                Err(BucketError::InvalidArchive {
                    format: "sit".into(),
                    message: "Invalid StuffIt archive header".into(),
                })
            }
            "cpt" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 8 || data[0] != 0x01 {
                    return Err(BucketError::InvalidArchive {
                        format: "cpt".into(),
                        message: "Invalid Compact Pro header".into(),
                    });
                }
                let dir_off = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
                if dir_off + 7 > data.len() {
                    return Err(BucketError::InvalidArchive {
                        format: "cpt".into(),
                        message: "Truncated Compact Pro directory".into(),
                    });
                }
                let num_entries = u16::from_be_bytes([data[dir_off + 4], data[dir_off + 5]]) as usize;
                let comment_len = data[dir_off + 6] as usize;
                let mut pos = dir_off + 7 + comment_len;
                let mut extracted = 0usize;
                for _ in 0..num_entries {
                    if pos >= data.len() {
                        break;
                    }
                    let raw_len = data[pos];
                    let is_dir = (raw_len & 0x80) != 0;
                    let nlen = (raw_len & 0x3F) as usize;
                    pos += 1;
                    if pos + nlen > data.len() {
                        break;
                    }
                    let name = String::from_utf8_lossy(&data[pos..pos + nlen]).to_string();
                    pos += nlen;
                    if is_dir {
                        pos = pos.saturating_add(2);
                        continue;
                    }
                    if pos + 45 > data.len() {
                        break;
                    }
                    let file_off = u32::from_be_bytes(data[pos + 21..pos + 25].try_into().unwrap()) as usize;
                    let rsrc_comp = u32::from_be_bytes(data[pos + 37..pos + 41].try_into().unwrap()) as usize;
                    let data_comp = u32::from_be_bytes(data[pos + 41..pos + 45].try_into().unwrap()) as usize;
                    let flags = u16::from_be_bytes([data[pos + 27], data[pos + 28]]);
                    pos += 45;
                    if !name.is_empty() && (flags & 0x06) == 0 && opts.should_extract(&name) {
                        let start = (file_off + rsrc_comp).min(data.len());
                        let end = (start + data_comp).min(data.len());
                        let out = dest_dir.join(sanitize_entry_path(&name)?);
                        if let Some(p) = out.parent() {
                            std::fs::create_dir_all(p)?;
                        }
                        std::fs::write(out, &data[start..end])?;
                        extracted += 1;
                    }
                }
                Ok(extracted)
            }
            "bootimg" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 64 || &data[0..8] != b"ANDROID!" {
                    return Err(BucketError::InvalidArchive {
                        format: "bootimg".into(),
                        message: "Invalid Android boot image magic".into(),
                    });
                }
                let kernel_sz = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
                let ramdisk_sz = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
                let second_sz = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
                let page_sz = (u32::from_le_bytes(data[36..40].try_into().unwrap()) as usize).max(2048);
                let align = |sz: usize| -> usize { sz.div_ceil(page_sz) * page_sz };
                let mut pos = page_sz;
                let mut extracted = 0usize;
                for (name, sz) in [
                    ("kernel.img", kernel_sz),
                    ("ramdisk.cpio.gz", ramdisk_sz),
                    ("second.bin", second_sz),
                ] {
                    if sz > 0 && pos < data.len() {
                        let end = (pos + sz).min(data.len());
                        if opts.should_extract(name) {
                            std::fs::write(dest_dir.join(name), &data[pos..end])?;
                            extracted += 1;
                        }
                        pos += align(sz);
                    }
                }
                Ok(extracted)
            }
            "par2" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 64 || &data[0..8] != b"PAR2\0PKT" {
                    return Err(BucketError::InvalidArchive {
                        format: "par2".into(),
                        message: "Invalid PAR2 packet magic".into(),
                    });
                }
                let mut pos = 0usize;
                let mut idx = 0usize;
                let mut extracted = 0usize;
                while pos + 64 <= data.len() && &data[pos..pos + 8] == b"PAR2\0PKT" {
                    let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
                    if pkt_len < 64 || pos + pkt_len > data.len() {
                        break;
                    }
                    let ptype = String::from_utf8_lossy(&data[pos + 48..pos + 64])
                        .replace('\0', "_")
                        .trim_matches('_')
                        .replace(' ', "_")
                        .replace('.', "");
                    let name = format!("packet_{idx:03}_{ptype}.bin");
                    if opts.should_extract(&name) {
                        std::fs::write(
                            dest_dir.join(sanitize_entry_path(&name)?),
                            &data[pos + 64..pos + pkt_len],
                        )?;
                        extracted += 1;
                    }
                    pos += pkt_len;
                    idx += 1;
                }
                Ok(extracted)
            }
            "bkf" | "dar" | "hdf5" | "avro" => {
                let entries = self.list(archive_path, desc)?;
                let Some(entry) = entries.first() else {
                    return Ok(0);
                };
                if opts.should_extract(&entry.path) {
                    stream_slice_to_file(
                        archive_path,
                        0,
                        entry.size,
                        &dest_dir.join(sanitize_entry_path(&entry.path)?),
                    )?;
                    return Ok(1);
                }
                Ok(0)
            }
            "fw_carve" => {
                let data = std::fs::read(archive_path)?;
                let hits = carve_firmware_signatures(&data);
                let mut extracted = 0usize;
                for (i, (off, ext, end)) in hits.into_iter().enumerate() {
                    let name = format!("carved_{i:03}_0x{off:06x}.{ext}");
                    if opts.should_extract(&name) {
                        std::fs::write(dest_dir.join(sanitize_entry_path(&name)?), &data[off..end])?;
                        extracted += 1;
                    }
                }
                Ok(extracted)
            }
            "npy" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 10 || &data[0..6] != b"\x93NUMPY" {
                    return Err(BucketError::InvalidArchive {
                        format: "npy".into(),
                        message: "Invalid NumPy .npy magic".into(),
                    });
                }
                let hlen = u16::from_le_bytes([data[8], data[9]]) as usize;
                let hdr_end = (10 + hlen).min(data.len());
                let mut extracted = 0usize;
                if opts.should_extract("header.txt") {
                    std::fs::write(dest_dir.join("header.txt"), &data[10..hdr_end])?;
                    extracted += 1;
                }
                if opts.should_extract("array.bin") {
                    std::fs::write(dest_dir.join("array.bin"), &data[hdr_end..])?;
                    extracted += 1;
                }
                Ok(extracted)
            }
            "fits" => {
                let data = std::fs::read(archive_path)?;
                if data.len() < 80 || !data.starts_with(b"SIMPLE  =") {
                    return Err(BucketError::InvalidArchive {
                        format: "fits".into(),
                        message: "Invalid FITS header".into(),
                    });
                }
                let hdr_blocks = data
                    .chunks(2880)
                    .position(|blk| blk.windows(4).any(|w| w == b"END "))
                    .map(|idx| (idx + 1) * 2880)
                    .unwrap_or_else(|| 2880.min(data.len()));
                let mut extracted = 0usize;
                if opts.should_extract("header.txt") {
                    std::fs::write(dest_dir.join("header.txt"), &data[..hdr_blocks])?;
                    extracted += 1;
                }
                if opts.should_extract("hdu_data.bin") {
                    std::fs::write(dest_dir.join("hdu_data.bin"), &data[hdr_blocks..])?;
                    extracted += 1;
                }
                Ok(extracted)
            }
            "parquet" => {
                let (file_len, head, tail) = read_header_and_tail(archive_path, 4, 8)?;
                if file_len < 12 || head != b"PAR1" || tail.len() < 8 || &tail[4..8] != b"PAR1" {
                    return Err(BucketError::InvalidArchive {
                        format: "parquet".into(),
                        message: "Invalid Apache Parquet PAR1 magic".into(),
                    });
                }
                let flen = u32::from_le_bytes(tail[0..4].try_into().unwrap()) as u64;
                let fstart = file_len.saturating_sub(8 + flen);
                let mut extracted = 0usize;
                if opts.should_extract("footer_thrift.bin") && fstart >= 4 {
                    stream_slice_to_file(archive_path, fstart, flen, &dest_dir.join("footer_thrift.bin"))?;
                    extracted += 1;
                }
                if opts.should_extract("row_groups.bin") && fstart >= 4 {
                    stream_slice_to_file(archive_path, 4, fstart - 4, &dest_dir.join("row_groups.bin"))?;
                    extracted += 1;
                }
                Ok(extracted)
            }
            "rosbag" => {
                let entries = self.list(archive_path, desc)?;
                let Some(entry) = entries.first() else {
                    return Ok(0);
                };
                if opts.should_extract(&entry.path) {
                    stream_slice_to_file(
                        archive_path,
                        13,
                        entry.size,
                        &dest_dir.join(sanitize_entry_path(&entry.path)?),
                    )?;
                    return Ok(1);
                }
                Ok(0)
            }
            "orc" => {
                let (file_len, head, tail) = read_header_and_tail(archive_path, 3, 1)?;
                if file_len < 8 || head != b"ORC" || tail.is_empty() {
                    return Err(BucketError::InvalidArchive {
                        format: "orc".into(),
                        message: "Invalid Apache ORC header".into(),
                    });
                }
                let name = format!("{stem}_stripes.bin");
                if opts.should_extract(&name) {
                    let ps_len = tail[0] as u64;
                    let end = if ps_len > 0 && ps_len < file_len {
                        file_len - 1 - ps_len
                    } else {
                        file_len
                    };
                    stream_slice_to_file(
                        archive_path,
                        3,
                        end.saturating_sub(3),
                        &dest_dir.join(sanitize_entry_path(&name)?),
                    )?;
                    return Ok(1);
                }
                Ok(0)
            }
            "veeam" => {
                let (file_len, head) = read_header(archive_path, 64)?;
                let name = if head.trim_ascii_start().starts_with(b"<") {
                    format!("{stem}.xml")
                } else {
                    format!("{stem}.veeam_raw")
                };
                if opts.should_extract(&name) {
                    stream_slice_to_file(
                        archive_path,
                        0,
                        file_len,
                        &dest_dir.join(sanitize_entry_path(&name)?),
                    )?;
                    return Ok(1);
                }
                Ok(0)
            }
            other => Err(BucketError::UnknownFormatId(other.to_string())),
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

fn carve_firmware_signatures(data: &[u8]) -> Vec<(usize, &'static str, usize)> {
    const SIGS: &[(&[u8], &str)] = &[
        (b"hsqs", "squashfs"),
        (b"sqsh", "squashfs"),
        (b"\xFD7zXZ\x00", "xz"),
        (b"\x28\xB5\x2F\xFD", "zst"),
        (b"\x1F\x8B\x08", "gz"),
        (b"ANDROID!", "bootimg"),
        (b"\x27\x05\x19\x56", "uimage"),
        (b"070701", "cpio"),
    ];
    let mut hits: Vec<(usize, &'static str)> = Vec::new();
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let mut matched = None;
        for &(sig, ext) in SIGS {
            if data[i..].starts_with(sig) {
                matched = Some((i, ext));
                break;
            }
        }
        if let Some((off, ext)) = matched {
            hits.push((off, ext));
            i += 64;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(hits.len());
    for idx in 0..hits.len() {
        let (off, ext) = hits[idx];
        let end = hits.get(idx + 1).map(|h| h.0).unwrap_or(data.len());
        out.push((off, ext, end));
    }
    out
}
