use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct TextEncodingBackend;

const XX_ALPHABET: &[u8; 64] = b"+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn uu_encode_bytes(name: &str, data: &[u8]) -> String {
    let mut out = format!("begin 644 {name}\n");
    for chunk in data.chunks(45) {
        let len_ch = ((chunk.len() as u8) + 32) as char;
        out.push(len_ch);
        for tri in chunk.chunks(3) {
            let b0 = tri[0];
            let b1 = *tri.get(1).unwrap_or(&0);
            let b2 = *tri.get(2).unwrap_or(&0);
            let c0 = (b0 >> 2) & 0x3F;
            let c1 = ((b0 << 4) | (b1 >> 4)) & 0x3F;
            let c2 = ((b1 << 2) | (b2 >> 6)) & 0x3F;
            let c3 = b2 & 0x3F;
            for v in [c0, c1, c2, c3] {
                out.push(if v == 0 { '`' } else { (v + 32) as char });
            }
        }
        out.push('\n');
    }
    out.push_str("`\nend\n");
    out
}

fn uu_decode_bytes(text: &str) -> Result<(Option<String>, Vec<u8>)> {
    let mut name = None;
    let mut out = Vec::new();
    let mut in_body = false;

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if !in_body {
            if let Some(rest) = line.strip_prefix("begin ") {
                let mut parts = rest.splitn(2, ' ');
                let _mode = parts.next();
                if let Some(n) = parts.next() {
                    name = Some(n.trim().to_string());
                }
                in_body = true;
            }
            continue;
        }
        if line == "end" {
            break;
        }
        if line.is_empty() || line == "`" {
            continue;
        }
        let bytes = line.as_bytes();
        let len = (bytes[0].wrapping_sub(32)) & 0x3F;
        if len == 0 {
            continue;
        }
        let mut line_out = Vec::new();
        for quad in bytes[1..].chunks(4) {
            let dec = |b: u8| -> u8 {
                if b == b'`' {
                    0
                } else {
                    b.wrapping_sub(32) & 0x3F
                }
            };
            let v0 = dec(*quad.first().unwrap_or(&b'`'));
            let v1 = dec(*quad.get(1).unwrap_or(&b'`'));
            let v2 = dec(*quad.get(2).unwrap_or(&b'`'));
            let v3 = dec(*quad.get(3).unwrap_or(&b'`'));
            line_out.push((v0 << 2) | (v1 >> 4));
            line_out.push((v1 << 4) | (v2 >> 2));
            line_out.push((v2 << 6) | v3);
        }
        line_out.truncate(len as usize);
        out.extend_from_slice(&line_out);
    }
    if !in_body {
        return Err(BucketError::InvalidArchive {
            format: "uu".into(),
            message: "Missing 'begin' header in UUencoded file".into(),
        });
    }
    Ok((name, out))
}

fn xx_encode_bytes(name: &str, data: &[u8]) -> String {
    let mut out = format!("begin 644 {name}\n");
    for chunk in data.chunks(45) {
        out.push(XX_ALPHABET[chunk.len()] as char);
        for tri in chunk.chunks(3) {
            let b0 = tri[0];
            let b1 = *tri.get(1).unwrap_or(&0);
            let b2 = *tri.get(2).unwrap_or(&0);
            let c0 = ((b0 >> 2) & 0x3F) as usize;
            let c1 = (((b0 << 4) | (b1 >> 4)) & 0x3F) as usize;
            let c2 = (((b1 << 2) | (b2 >> 6)) & 0x3F) as usize;
            let c3 = (b2 & 0x3F) as usize;
            for v in [c0, c1, c2, c3] {
                out.push(XX_ALPHABET[v] as char);
            }
        }
        out.push('\n');
    }
    out.push_str("+\nend\n");
    out
}

fn xx_val(b: u8) -> u8 {
    XX_ALPHABET.iter().position(|&c| c == b).unwrap_or(0) as u8
}

fn xx_decode_bytes(text: &str) -> Result<(Option<String>, Vec<u8>)> {
    let mut name = None;
    let mut out = Vec::new();
    let mut in_body = false;

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if !in_body {
            if let Some(rest) = line.strip_prefix("begin ") {
                let mut parts = rest.splitn(2, ' ');
                let _mode = parts.next();
                if let Some(n) = parts.next() {
                    name = Some(n.trim().to_string());
                }
                in_body = true;
            }
            continue;
        }
        if line == "end" {
            break;
        }
        if line.is_empty() || line == "+" {
            continue;
        }
        let bytes = line.as_bytes();
        let len = xx_val(bytes[0]);
        if len == 0 {
            continue;
        }
        let mut line_out = Vec::new();
        for quad in bytes[1..].chunks(4) {
            let v0 = xx_val(*quad.first().unwrap_or(&b'+'));
            let v1 = xx_val(*quad.get(1).unwrap_or(&b'+'));
            let v2 = xx_val(*quad.get(2).unwrap_or(&b'+'));
            let v3 = xx_val(*quad.get(3).unwrap_or(&b'+'));
            line_out.push((v0 << 2) | (v1 >> 4));
            line_out.push((v1 << 4) | (v2 >> 2));
            line_out.push((v2 << 6) | v3);
        }
        line_out.truncate(len as usize);
        out.extend_from_slice(&line_out);
    }
    if !in_body {
        return Err(BucketError::InvalidArchive {
            format: "xxe".into(),
            message: "Missing 'begin' header in XXencoded file".into(),
        });
    }
    Ok((name, out))
}

fn yenc_encode_bytes(name: &str, data: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(data);
    let mut out = format!("=ybegin line=128 size={} name={}\r\n", data.len(), name).into_bytes();
    let mut col = 0usize;
    for &b in data {
        let enc = b.wrapping_add(42);
        if matches!(enc, 0x00 | 0x0A | 0x0D | 0x3D) {
            out.push(b'=');
            out.push(enc.wrapping_add(64));
            col += 2;
        } else {
            out.push(enc);
            col += 1;
        }
        if col >= 128 {
            out.extend_from_slice(b"\r\n");
            col = 0;
        }
    }
    if col > 0 {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("=yend size={} crc32={crc:08x}\r\n", data.len()).as_bytes());
    out
}

fn yenc_decode_bytes(raw: &[u8]) -> Result<(Option<String>, Vec<u8>)> {
    let mut name = None;
    let mut out = Vec::new();
    let mut in_body = false;

    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"=ybegin ") {
            if let Ok(s) = std::str::from_utf8(line)
                && let Some(idx) = s.find("name=")
            {
                name = Some(s[idx + 5..].trim().to_string());
            }
            in_body = true;
            continue;
        }
        if line.starts_with(b"=ypart ") {
            continue;
        }
        if line.starts_with(b"=yend ") {
            break;
        }
        if !in_body {
            continue;
        }
        let mut i = 0;
        while i < line.len() {
            if line[i] == b'=' && i + 1 < line.len() {
                out.push(line[i + 1].wrapping_sub(64).wrapping_sub(42));
                i += 2;
            } else {
                out.push(line[i].wrapping_sub(42));
                i += 1;
            }
        }
    }
    if !in_body {
        return Err(BucketError::InvalidArchive {
            format: "yenc".into(),
            message: "Missing =ybegin header".into(),
        });
    }
    Ok((name, out))
}

const HQX_ALPHABET: &[u8; 64] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";

fn hqx_encode_bytes(name: &str, data: &[u8]) -> String {
    // Minimal BinHex 4.0 header + data fork + empty resource fork
    let mut stream = Vec::new();
    let name_bytes = name.as_bytes();
    let nlen = name_bytes.len().min(63) as u8;
    stream.push(nlen);
    stream.extend_from_slice(&name_bytes[..nlen as usize]);
    stream.push(0); // version
    stream.extend_from_slice(b"BINA"); // type
    stream.extend_from_slice(b"dosa"); // creator
    stream.extend_from_slice(&0u16.to_be_bytes()); // flags
    stream.extend_from_slice(&(data.len() as u32).to_be_bytes()); // data fork len
    stream.extend_from_slice(&0u32.to_be_bytes()); // resource fork len
    stream.extend_from_slice(&0u16.to_be_bytes()); // header crc placeholder
    stream.extend_from_slice(data);
    stream.extend_from_slice(&0u16.to_be_bytes()); // data crc placeholder
    stream.extend_from_slice(&0u16.to_be_bytes()); // rsrc crc placeholder

    // Escape literal 0x90 as 0x90 0x00
    let mut rle = Vec::with_capacity(stream.len());
    for b in stream {
        rle.push(b);
        if b == 0x90 {
            rle.push(0x00);
        }
    }

    let mut out = String::from("(This file must be converted with BinHex 4.0)\n:");
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut col = 1usize;
    for b in rle {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let idx = ((acc >> bits) & 0x3F) as usize;
            out.push(HQX_ALPHABET[idx] as char);
            col += 1;
            if col >= 64 {
                out.push('\n');
                col = 0;
            }
        }
    }
    if bits > 0 {
        let idx = ((acc << (6 - bits)) & 0x3F) as usize;
        out.push(HQX_ALPHABET[idx] as char);
    }
    out.push_str(":\n");
    out
}

fn hqx_decode_bytes(text: &str) -> Result<(Option<String>, Vec<u8>)> {
    let start = text.find(':').ok_or_else(|| BucketError::InvalidArchive {
        format: "hqx".into(),
        message: "Missing BinHex ':' delimiter".into(),
    })?;
    let rest = &text[start + 1..];
    let end = rest.find(':').unwrap_or(rest.len());
    let body = &rest[..end];

    let mut raw_rle = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in body.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let Some(val) = HQX_ALPHABET.iter().position(|&c| c == b) else {
            return Err(BucketError::InvalidArchive {
                format: "hqx".into(),
                message: "Invalid BinHex character".into(),
            });
        };
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw_rle.push(((acc >> bits) & 0xFF) as u8);
        }
    }

    let mut decoded = Vec::new();
    let mut i = 0;
    while i < raw_rle.len() {
        let b = raw_rle[i];
        if b == 0x90 && i + 1 < raw_rle.len() {
            let count = raw_rle[i + 1];
            if count == 0 {
                decoded.push(0x90);
            } else if let Some(&prev) = decoded.last() {
                for _ in 1..count {
                    decoded.push(prev);
                }
            }
            i += 2;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    if decoded.is_empty() {
        return Err(BucketError::InvalidArchive {
            format: "hqx".into(),
            message: "Empty BinHex payload".into(),
        });
    }
    let nlen = decoded[0] as usize;
    let hdr_end = 1 + nlen + 1 + 4 + 4 + 2 + 4 + 4 + 2;
    if decoded.len() < hdr_end {
        return Err(BucketError::InvalidArchive {
            format: "hqx".into(),
            message: "Truncated BinHex header".into(),
        });
    }
    let name = String::from_utf8_lossy(&decoded[1..1 + nlen]).to_string();
    let data_len_off = 1 + nlen + 1 + 4 + 4 + 2;
    let data_len = u32::from_be_bytes(decoded[data_len_off..data_len_off + 4].try_into().unwrap()) as usize;
    let data_end = (hdr_end + data_len).min(decoded.len());
    Ok((Some(name), decoded[hdr_end..data_end].to_vec()))
}

fn fallback_name(archive_path: &Path, desc: &FormatDescriptor) -> String {
    let name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "decoded.bin".to_string());
    let lower = name.to_ascii_lowercase();
    for ext in &desc.extensions {
        let suffix = format!(".{ext}");
        if lower.ends_with(&suffix) && name.len() > suffix.len() {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}.bin")
}

fn decode_payload(archive_path: &Path, desc: &FormatDescriptor) -> Result<(String, Vec<u8>)> {
    if desc.id.0 == "yenc" {
        let raw = std::fs::read(archive_path)?;
        let (name, bytes) = yenc_decode_bytes(&raw)?;
        return Ok((name.unwrap_or_else(|| fallback_name(archive_path, desc)), bytes));
    }
    let text = std::fs::read_to_string(archive_path).map_err(|e| BucketError::InvalidArchive {
        format: desc.id.0.clone(),
        message: e.to_string(),
    })?;
    match desc.id.0.as_str() {
        "uu" => {
            let (name, bytes) = uu_decode_bytes(&text)?;
            Ok((name.unwrap_or_else(|| fallback_name(archive_path, desc)), bytes))
        }
        "xxe" => {
            let (name, bytes) = xx_decode_bytes(&text)?;
            Ok((name.unwrap_or_else(|| fallback_name(archive_path, desc)), bytes))
        }
        "hqx" => {
            let (name, bytes) = hqx_decode_bytes(&text)?;
            Ok((name.unwrap_or_else(|| fallback_name(archive_path, desc)), bytes))
        }
        "b64" => {
            let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = STANDARD
                .decode(cleaned)
                .map_err(|e| BucketError::InvalidArchive {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
            Ok((fallback_name(archive_path, desc), bytes))
        }
        other => Err(BucketError::UnknownFormatId(other.to_string())),
    }
}

impl ArchiveBackend for TextEncodingBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let compressed_size = std::fs::metadata(archive_path)?.len();
        let (name, bytes) = decode_payload(archive_path, desc)?;
        Ok(vec![ArchiveEntry {
            path: name,
            kind: EntryKind::File,
            size: bytes.len() as u64,
            compressed_size: Some(compressed_size),
            modified: None,
            mode: None,
            crc32: None,
        }])
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let (name, bytes) = decode_payload(archive_path, desc)?;
        let rel = sanitize_entry_path(&name)?;
        let out_path = dest_dir.join(rel);
        if out_path.exists() && !opts.overwrite {
            return Err(BucketError::AlreadyExists(out_path));
        }
        let mut out = BufWriter::new(File::create(&out_path)?);
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(1)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        _opts: &CreateOptions,
    ) -> Result<usize> {
        if inputs.len() != 1 || inputs[0].is_dir() {
            return Err(BucketError::Backend {
                format: desc.id.0.clone(),
                message: "Text encoding formats accept a single file input".into(),
            });
        }
        let raw = std::fs::read(inputs[0])?;
        let fname = inputs[0]
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".to_string());

        if desc.id.0 == "yenc" {
            let encoded = yenc_encode_bytes(&fname, &raw);
            std::fs::write(archive_path, encoded)?;
            return Ok(1);
        }
        let encoded = match desc.id.0.as_str() {
            "uu" => uu_encode_bytes(&fname, &raw),
            "xxe" => xx_encode_bytes(&fname, &raw),
            "hqx" => hqx_encode_bytes(&fname, &raw),
            "b64" => STANDARD.encode(&raw),
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        };
        std::fs::write(archive_path, encoded)?;
        Ok(1)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let errors = match decode_payload(archive_path, desc) {
            Ok(_) => Vec::new(),
            Err(e) => vec![e.to_string()],
        };
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: 1,
            ok: errors.is_empty(),
            errors,
        })
    }
}
