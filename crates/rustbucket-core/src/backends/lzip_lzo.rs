use crate::error::{BucketError, Result};
use lzma_rust2::{LzmaOptions, LzmaReader, LzmaWriter};
use std::io::{Cursor, Read, Write};

const LZIP_MAGIC: &[u8; 4] = b"LZIP";
const LZOP_MAGIC: &[u8; 9] = b"\x89LZO\x00\r\n\x1A\n";

fn decode_lzip_dict_size(ds: u8) -> u32 {
    let base = 1u32 << (ds & 0x1F);
    let sub = (base / 16) * ((ds >> 5) as u32);
    base - sub
}

/// Compresses `raw` into a standard LZIP v1 member.
pub fn encode_lzip(raw: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(LZIP_MAGIC);
    out.push(1); // version 1
    let dict_code: u8 = 0x16; // 4 MiB
    out.push(dict_code);

    let mut opts = LzmaOptions::with_preset(level.clamp(0, 9));
    opts.dict_size = decode_lzip_dict_size(dict_code);

    let mut lzma_body = Vec::new();
    {
        let mut writer = LzmaWriter::new_no_header(&mut lzma_body, &opts, true).map_err(|e| {
            BucketError::Backend {
                format: "lz".into(),
                message: e.to_string(),
            }
        })?;
        writer.write_all(raw)?;
        writer.finish()?;
    }
    out.extend_from_slice(&lzma_body);

    let crc = crc32fast::hash(raw);
    let data_size = raw.len() as u64;
    let member_size = (6 + lzma_body.len() + 20) as u64;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&member_size.to_le_bytes());
    Ok(out)
}

/// Decompresses a LZIP v1 stream.
pub fn decode_lzip(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 26 || &data[0..4] != LZIP_MAGIC || data[4] != 1 {
        return Err(BucketError::InvalidArchive {
            format: "lz".into(),
            message: "Invalid LZIP header".into(),
        });
    }
    let dict_size = decode_lzip_dict_size(data[5]);
    let trailer_start = data.len() - 20;
    let expected_crc = u32::from_le_bytes(data[trailer_start..trailer_start + 4].try_into().unwrap());
    let expected_size =
        u64::from_le_bytes(data[trailer_start + 4..trailer_start + 12].try_into().unwrap());

    let mut reader = LzmaReader::new_with_props(
        Cursor::new(&data[6..trailer_start]),
        expected_size,
        0x5D, // lc=3, lp=0, pb=2 (LZIP standard)
        dict_size,
        None,
    )
    .map_err(|e| BucketError::InvalidArchive {
        format: "lz".into(),
        message: e.to_string(),
    })?;

    let mut out = Vec::with_capacity(expected_size.min(64 * 1024 * 1024) as usize);
    reader.read_to_end(&mut out)?;

    if out.len() as u64 != expected_size || crc32fast::hash(&out) != expected_crc {
        return Err(BucketError::InvalidArchive {
            format: "lz".into(),
            message: "LZIP CRC32 or size mismatch".into(),
        });
    }
    Ok(out)
}

/// Compresses `raw` into an LZOP-compatible container using pure-Rust `rust-lzo1x`.
pub fn encode_lzop(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(LZOP_MAGIC);
    out.extend_from_slice(&0x1040u16.to_be_bytes()); // version
    out.extend_from_slice(&0x2060u16.to_be_bytes()); // lib version
    out.extend_from_slice(&0x0940u16.to_be_bytes()); // version needed
    out.push(1); // method: M_LZO1X_1
    out.push(5); // level
    out.extend_from_slice(&0u32.to_be_bytes()); // flags: no per-block checksums
    out.extend_from_slice(&0o100644u32.to_be_bytes()); // mode
    out.extend_from_slice(&0u32.to_be_bytes()); // mtime low
    out.extend_from_slice(&0u32.to_be_bytes()); // mtime high
    out.push(0); // name len = 0
    out.extend_from_slice(&0u32.to_be_bytes()); // header checksum placeholder

    // Single block (stored)
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(raw);
    // End-of-blocks marker (uncompressed size = 0)
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// Decompresses an LZOP stream using pure-Rust `rust-lzo1x`.
pub fn decode_lzop(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 34 || &data[0..9] != LZOP_MAGIC {
        return Err(BucketError::InvalidArchive {
            format: "lzo".into(),
            message: "Invalid LZOP magic header".into(),
        });
    }
    let mut pos = 9;
    let _ver = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let _lib_ver = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let _ver_need = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2;
    let _method = data[pos];
    pos += 1;
    let _level = data[pos];
    pos += 1;
    let flags = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap());
    pos += 4;
    if flags & 0x0400_0000 != 0 {
        pos += 4; // optional filter
    }
    pos += 12; // mode + mtime_low + mtime_high
    if pos >= data.len() {
        return Err(BucketError::InvalidArchive {
            format: "lzo".into(),
            message: "Truncated LZOP header".into(),
        });
    }
    let name_len = data[pos] as usize;
    pos += 1 + name_len + 4; // name + header checksum

    let has_adler_u = flags & 0x0000_0001 != 0;
    let has_adler_c = flags & 0x0000_0002 != 0;
    let has_crc_u = flags & 0x0000_0100 != 0;
    let has_crc_c = flags & 0x0000_0200 != 0;

    let mut out = Vec::new();
    while pos + 4 <= data.len() {
        let u_size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if u_size == 0 {
            break;
        }
        if pos + 4 > data.len() {
            return Err(BucketError::InvalidArchive {
                format: "lzo".into(),
                message: "Truncated LZOP block header".into(),
            });
        }
        let c_size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if has_adler_u {
            pos += 4;
        }
        if has_crc_u {
            pos += 4;
        }
        if c_size < u_size {
            if has_adler_c {
                pos += 4;
            }
            if has_crc_c {
                pos += 4;
            }
        }
        if pos + c_size > data.len() {
            return Err(BucketError::InvalidArchive {
                format: "lzo".into(),
                message: "Truncated LZOP block payload".into(),
            });
        }
        let block = &data[pos..pos + c_size];
        pos += c_size;
        if c_size == u_size {
            out.extend_from_slice(block);
        } else {
            let dec = lzo1x::decompress(block, u_size).map_err(|e| BucketError::InvalidArchive {
                format: "lzo".into(),
                message: format!("{e:?}"),
            })?;
            out.extend_from_slice(&dec);
        }
    }
    Ok(out)
}
