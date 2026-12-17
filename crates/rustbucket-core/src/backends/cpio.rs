use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use bzip2::Compression as BzCompression;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use bzip3::BlockSize;
use bzip3::read::Bz3Decoder;
use bzip3::write::Bz3Encoder;
use flate2::Compression as GzCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use liblzma::read::XzDecoder;
use liblzma::stream::{LzmaOptions, Stream};
use liblzma::write::XzEncoder;
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct CpioBackend;

/// If the file starts with an RPM lead (`\xED\xAB\xEE\xDB`), skip the RPM lead + signature + main header
/// and return a decompressed reader for the embedded CPIO payload.
fn open_cpio_or_rpm_reader<'a>(archive_path: &Path) -> Result<Box<dyn Read + 'a>> {
    let mut file = BufReader::new(File::open(archive_path)?);
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;

    if &magic == b"\xED\xAB\xEE\xDB" {
        // RPM lead is 96 bytes total.
        file.seek(SeekFrom::Start(96))?;
        // Skip signature header + main header (both start with RPM header magic 8E AD E8 01).
        for i in 0..2 {
            let mut hdr = [0u8; 16];
            file.read_exact(&mut hdr)?;
            if &hdr[0..4] != b"\x8E\xAD\xE8\x01" {
                return Err(BucketError::InvalidArchive {
                    format: "rpm".into(),
                    message: "Invalid RPM header magic".into(),
                });
            }
            let nindex = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as u64;
            let hsize = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
            let skip = nindex * 16 + hsize;
            file.seek(SeekFrom::Current(skip as i64))?;
            // Signature header (i == 0) is padded to an 8-byte boundary.
            if i == 0 {
                let pos = file.stream_position()?;
                let pad = (8 - (pos % 8)) % 8;
                if pad > 0 {
                    file.seek(SeekFrom::Current(pad as i64))?;
                }
            }
        }
        // Detect payload compression magic.
        let pos = file.stream_position()?;
        let mut p_magic = [0u8; 6];
        let n = file.read(&mut p_magic)?;
        file.seek(SeekFrom::Start(pos))?;

        let slice = &p_magic[..n];
        if slice.starts_with(b"\x1F\x8B") {
            return Ok(Box::new(GzDecoder::new(file)));
        } else if slice.starts_with(b"\xFD7zXZ\x00") {
            return Ok(Box::new(XzDecoder::new(file)));
        } else if slice.starts_with(b"\x28\xB5\x2F\xFD") {
            return Ok(Box::new(zstd::stream::read::Decoder::new(file)?));
        } else if slice.starts_with(b"BZh") {
            return Ok(Box::new(BzDecoder::new(file)));
        } else if slice.starts_with(b"\x04\x22\x4D\x18") {
            return Ok(Box::new(FrameDecoder::new(file)));
        }
        return Ok(Box::new(file));
    }

    file.seek(SeekFrom::Start(0))?;
    let mut p_magic = [0u8; 6];
    let n = file.read(&mut p_magic)?;
    file.seek(SeekFrom::Start(0))?;
    let slice = &p_magic[..n];
    if slice.starts_with(b"\x1F\x8B") {
        Ok(Box::new(GzDecoder::new(file)))
    } else if slice.starts_with(b"\xFD7zXZ\x00") {
        Ok(Box::new(XzDecoder::new(file)))
    } else if slice.starts_with(b"\x28\xB5\x2F\xFD") {
        Ok(Box::new(zstd::stream::read::Decoder::new(file)?))
    } else if slice.starts_with(b"BZh") {
        Ok(Box::new(BzDecoder::new(file)))
    } else if slice.starts_with(b"BZ3v1") {
        Ok(Box::new(Bz3Decoder::new(file).map_err(|e| BucketError::Backend {
            format: "cpio.bz3".into(),
            message: e.to_string(),
        })?))
    } else if slice.starts_with(b"\x04\x22\x4D\x18") {
        Ok(Box::new(FrameDecoder::new(file)))
    } else if path_ext_is(archive_path, "cpio.br") {
        Ok(Box::new(brotli::Decompressor::new(file, 4096)))
    } else if path_ext_is(archive_path, "cpio.lzo") {
        let mut raw = Vec::new();
        let mut f = file;
        f.read_to_end(&mut raw)?;
        let dec = crate::backends::lzip_lzo::decode_lzop(&raw)?;
        Ok(Box::new(std::io::Cursor::new(dec)))
    } else if path_ext_is(archive_path, "cpio.lzma") {
        let stream = Stream::new_lzma_decoder(u64::MAX).map_err(|e| BucketError::Backend {
            format: "cpio.lzma".into(),
            message: e.to_string(),
        })?;
        Ok(Box::new(XzDecoder::new_stream(file, stream)))
    } else {
        Ok(Box::new(file))
    }
}

fn path_ext_is(path: &Path, suffix: &str) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase().ends_with(suffix))
        .unwrap_or(false)
}

enum CpioOutputWriter {
    Plain(BufWriter<File>),
    Gz(GzEncoder<BufWriter<File>>),
    Zst(zstd::stream::write::Encoder<'static, BufWriter<File>>),
    Xz(XzEncoder<BufWriter<File>>),
    Bz2(BzEncoder<BufWriter<File>>),
    Bz3(Bz3Encoder<BufWriter<File>>),
    Lz4(FrameEncoder<BufWriter<File>>),
    Br(Box<brotli::CompressorWriter<BufWriter<File>>>),
    BufferedLzo { file: BufWriter<File>, buf: Vec<u8> },
}

impl Write for CpioOutputWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(buf),
            Self::Gz(w) => w.write(buf),
            Self::Zst(w) => w.write(buf),
            Self::Xz(w) => w.write(buf),
            Self::Bz2(w) => w.write(buf),
            Self::Bz3(w) => w.write(buf),
            Self::Lz4(w) => w.write(buf),
            Self::Br(w) => w.write(buf),
            Self::BufferedLzo { buf: b, .. } => b.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Gz(w) => w.flush(),
            Self::Zst(w) => w.flush(),
            Self::Xz(_) => Ok(()),
            Self::Bz2(w) => w.flush(),
            Self::Bz3(w) => w.flush(),
            Self::Lz4(w) => w.flush(),
            Self::Br(w) => w.flush(),
            Self::BufferedLzo { .. } => Ok(()),
        }
    }
}

impl CpioOutputWriter {
    fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Plain(mut w) => w.flush(),
            Self::Gz(w) => {
                w.finish()?.flush()?;
                Ok(())
            }
            Self::Zst(w) => {
                w.finish()?.flush()?;
                Ok(())
            }
            Self::Xz(w) => {
                w.finish()?.flush()?;
                Ok(())
            }
            Self::Bz2(w) => {
                w.finish()?.flush()?;
                Ok(())
            }
            Self::Bz3(mut w) => {
                w.flush()?;
                Ok(())
            }
            Self::Lz4(w) => {
                w.finish().map_err(std::io::Error::other)?.flush()?;
                Ok(())
            }
            Self::Br(mut w) => {
                w.flush()?;
                Ok(())
            }
            Self::BufferedLzo { mut file, buf } => {
                let encoded = crate::backends::lzip_lzo::encode_lzop(&buf);
                file.write_all(&encoded)?;
                file.flush()
            }
        }
    }
}

fn read_exact_or_eof(r: &mut dyn Read, buf: &mut [u8]) -> Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        let n = r.read(&mut buf[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            return Err(BucketError::InvalidArchive {
                format: "cpio".into(),
                message: "Unexpected EOF in CPIO ODC entry".into(),
            });
        }
        read += n;
    }
    Ok(true)
}

fn is_odc_cpio(archive_path: &Path) -> bool {
    if let Ok(mut r) = open_cpio_or_rpm_reader(archive_path) {
        let mut magic = [0u8; 6];
        if r.read_exact(&mut magic).is_ok() {
            return &magic == b"070707";
        }
    }
    false
}

fn list_odc_cpio(archive_path: &Path) -> Result<Vec<ArchiveEntry>> {
    let mut r = open_cpio_or_rpm_reader(archive_path)?;
    let mut entries = Vec::new();
    let mut hdr = [0u8; 76];
    while read_exact_or_eof(&mut r, &mut hdr)? {
        if &hdr[0..6] != b"070707" {
            return Err(BucketError::InvalidArchive {
                format: "cpio".into(),
                message: "Invalid CPIO ODC magic".into(),
            });
        }
        let mode = u32::from_str_radix(std::str::from_utf8(&hdr[18..24]).unwrap_or("0"), 8).unwrap_or(0);
        let mtime = i64::from_str_radix(std::str::from_utf8(&hdr[48..59]).unwrap_or("0"), 8).unwrap_or(0);
        let namesize = usize::from_str_radix(std::str::from_utf8(&hdr[59..65]).unwrap_or("0"), 8).unwrap_or(0);
        let filesize = u64::from_str_radix(std::str::from_utf8(&hdr[65..76]).unwrap_or("0"), 8).unwrap_or(0);
        let mut name_buf = vec![0u8; namesize];
        r.read_exact(&mut name_buf)?;
        let name = String::from_utf8_lossy(&name_buf)
            .trim_end_matches('\0')
            .to_string();
        if name == "TRAILER!!!" {
            break;
        }
        let mut skip = vec![0u8; filesize as usize];
        r.read_exact(&mut skip)?;
        entries.push(ArchiveEntry {
            path: name,
            kind: if mode & 0o040000 != 0 {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: filesize,
            compressed_size: None,
            modified: Some(mtime),
            mode: Some(mode),
            crc32: None,
        });
    }
    Ok(entries)
}

fn extract_odc_cpio(archive_path: &Path, dest_dir: &Path, opts: &ExtractOptions) -> Result<usize> {
    let mut r = open_cpio_or_rpm_reader(archive_path)?;
    let mut count = 0usize;
    let mut hdr = [0u8; 76];
    while read_exact_or_eof(&mut r, &mut hdr)? {
        if &hdr[0..6] != b"070707" {
            break;
        }
        let mode = u32::from_str_radix(std::str::from_utf8(&hdr[18..24]).unwrap_or("0"), 8).unwrap_or(0);
        let namesize = usize::from_str_radix(std::str::from_utf8(&hdr[59..65]).unwrap_or("0"), 8).unwrap_or(0);
        let filesize = usize::from_str_radix(std::str::from_utf8(&hdr[65..76]).unwrap_or("0"), 8).unwrap_or(0);
        let mut name_buf = vec![0u8; namesize];
        r.read_exact(&mut name_buf)?;
        let raw_name = String::from_utf8_lossy(&name_buf)
            .trim_end_matches('\0')
            .to_string();
        if raw_name == "TRAILER!!!" {
            break;
        }
        let mut data = vec![0u8; filesize];
        r.read_exact(&mut data)?;
        let rel = sanitize_entry_path(&raw_name)?;
        if !rel.as_os_str().is_empty() && opts.should_extract(&raw_name) {
            let out_path = dest_dir.join(&rel);
            if mode & 0o040000 != 0 {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &data)?;
            }
            count += 1;
        }
    }
    Ok(count)
}

impl ArchiveBackend for CpioBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        if is_odc_cpio(archive_path) {
            return list_odc_cpio(archive_path);
        }
        let mut reader = open_cpio_or_rpm_reader(archive_path)?;
        let mut entries = Vec::new();

        loop {
            let entry = cpio::NewcReader::new(reader)?;
            if entry.entry().is_trailer() {
                break;
            }
            let hdr = entry.entry();
            let kind = if hdr.mode() & 0o040000 != 0 {
                EntryKind::Directory
            } else if hdr.mode() & 0o120000 == 0o120000 {
                EntryKind::Symlink
            } else {
                EntryKind::File
            };
            entries.push(ArchiveEntry {
                path: hdr.name().to_string(),
                kind,
                size: hdr.file_size() as u64,
                compressed_size: None,
                modified: Some(hdr.mtime() as i64),
                mode: Some(hdr.mode()),
                crc32: None,
            });
            reader = entry.finish()?;
        }

        Ok(entries)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        _desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        if is_odc_cpio(archive_path) {
            return extract_odc_cpio(archive_path, dest_dir, opts);
        }
        let mut reader = open_cpio_or_rpm_reader(archive_path)?;
        let mut count = 0usize;

        loop {
            let mut entry = cpio::NewcReader::new(reader)?;
            if entry.entry().is_trailer() {
                break;
            }
            let rel = sanitize_entry_path(entry.entry().name())?;
            if !rel.as_os_str().is_empty() && opts.should_extract(entry.entry().name()) {
                let out_path = dest_dir.join(&rel);
                let is_dir = entry.entry().mode() & 0o040000 != 0;
                if is_dir {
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
                opts.report_progress(entry.entry().name(), count, None);
            }
            reader = entry.finish()?;
        }

        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        if desc.id.0 == "rpm" {
            return Err(BucketError::UnsupportedOperation {
                format: "rpm".into(),
                operation: "create",
            });
        }
        let level = opts.level.clamp(0, 9);
        let file = BufWriter::new(File::create(archive_path)?);
        let mut writer = match desc.id.0.as_str() {
            "cpio" => CpioOutputWriter::Plain(file),
            "cpio.gz" => CpioOutputWriter::Gz(GzEncoder::new(file, GzCompression::new(level))),
            "cpio.zst" => {
                let zstd_level = (level as i32 * 2 + 1).clamp(1, 19);
                CpioOutputWriter::Zst(zstd::stream::write::Encoder::new(file, zstd_level)?)
            }
            "cpio.xz" => CpioOutputWriter::Xz(XzEncoder::new(file, level)),
            "cpio.bz2" => CpioOutputWriter::Bz2(BzEncoder::new(file, BzCompression::new(level))),
            "cpio.bz3" => CpioOutputWriter::Bz3(Bz3Encoder::new(file, BlockSize::DEFAULT)),
            "cpio.lz4" => CpioOutputWriter::Lz4(FrameEncoder::new(file)),
            "cpio.br" => CpioOutputWriter::Br(Box::new(brotli::CompressorWriter::new(file, 4096, level.clamp(0, 11), 22))),
            "cpio.lzo" => CpioOutputWriter::BufferedLzo { file, buf: Vec::new() },
            "cpio.lzma" => {
                let lzma_opts = LzmaOptions::new_preset(level).map_err(|e| BucketError::Backend {
                    format: "cpio.lzma".into(),
                    message: e.to_string(),
                })?;
                let stream = Stream::new_lzma_encoder(&lzma_opts).map_err(|e| {
                    BucketError::Backend {
                        format: "cpio.lzma".into(),
                        message: e.to_string(),
                    }
                })?;
                CpioOutputWriter::Xz(XzEncoder::new_stream(file, stream))
            }
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        };
        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;

        for (ino, (disk_path, archive_name)) in items.into_iter().enumerate() {
            if disk_path.is_dir() {
                let b = cpio::NewcBuilder::new(&archive_name)
                    .ino(ino as u32 + 1)
                    .mode(0o040755);
                let w = b.write(writer, 0);
                writer = w.finish()?;
            } else {
                let meta = std::fs::metadata(&disk_path)?;
                let b = cpio::NewcBuilder::new(&archive_name)
                    .ino(ino as u32 + 1)
                    .mode(0o100644);
                let mut w = b.write(writer, meta.len() as u32);
                let mut f = BufReader::new(File::open(&disk_path)?);
                std::io::copy(&mut f, &mut w)?;
                writer = w.finish()?;
            }
            count += 1;
        }

        let writer = cpio::newc::trailer(writer)?;
        writer.finish()?;
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let mut reader = open_cpio_or_rpm_reader(archive_path)?;
        let mut checked = 0usize;
        let mut errors = Vec::new();

        loop {
            match cpio::NewcReader::new(reader) {
                Ok(mut entry) => {
                    if entry.entry().is_trailer() {
                        break;
                    }
                    checked += 1;
                    let name = entry.entry().name().to_string();
                    if let Err(e) = std::io::copy(&mut entry, &mut std::io::sink()) {
                        errors.push(format!("{name}: {e}"));
                    }
                    match entry.finish() {
                        Ok(r) => reader = r,
                        Err(e) => {
                            errors.push(e.to_string());
                            break;
                        }
                    }
                }
                Err(e) => {
                    errors.push(e.to_string());
                    break;
                }
            }
        }

        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: checked,
            ok: errors.is_empty(),
            errors,
        })
    }
}
