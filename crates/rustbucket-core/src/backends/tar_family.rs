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
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use tar::{Archive, Builder, EntryType};
use liblzma::read::XzDecoder;
use liblzma::stream::{LzmaOptions, Stream};
use liblzma::write::XzEncoder;

pub struct TarBackend;

fn open_tar_reader<'a>(
    archive_path: &Path,
    format_id: &str,
) -> Result<Box<dyn Read + 'a>> {
    let file = BufReader::new(File::open(archive_path)?);
    let reader: Box<dyn Read> = match format_id {
        "tar" => Box::new(file),
        "tar.gz" => Box::new(GzDecoder::new(file)),
        "tar.zst" => Box::new(zstd::stream::read::Decoder::new(file)?),
        "tar.xz" => Box::new(XzDecoder::new(file)),
        "tar.lzma" => {
            let stream = Stream::new_lzma_decoder(u64::MAX).map_err(|e| BucketError::Backend {
                format: "tar.lzma".into(),
                message: e.to_string(),
            })?;
            Box::new(XzDecoder::new_stream(file, stream))
        }
        "tar.bz2" => Box::new(BzDecoder::new(file)),
        "tar.bz3" => Box::new(Bz3Decoder::new(file).map_err(|e| BucketError::Backend {
            format: "tar.bz3".into(),
            message: e.to_string(),
        })?),
        "tar.lz4" => Box::new(FrameDecoder::new(file)),
        "tar.br" => Box::new(brotli::Decompressor::new(file, 4096)),
        "tar.sz" => Box::new(snap::read::FrameDecoder::new(file)),
        "tar.lz" => {
            let mut raw = Vec::new();
            std::io::BufReader::new(File::open(archive_path)?).read_to_end(&mut raw)?;
            let dec = crate::backends::lzip_lzo::decode_lzip(&raw)?;
            Box::new(std::io::Cursor::new(dec))
        }
        "tar.zpaq" => {
            let mut raw = Vec::new();
            std::io::BufReader::new(File::open(archive_path)?).read_to_end(&mut raw)?;
            let dec = omnizip_zpaq::decompress(&raw).map_err(|e| BucketError::Backend {
                format: "tar.zpaq".into(),
                message: e.to_string(),
            })?;
            Box::new(std::io::Cursor::new(dec))
        }
        "tar.lzo" => {
            let mut raw = Vec::new();
            std::io::BufReader::new(File::open(archive_path)?).read_to_end(&mut raw)?;
            let dec = crate::backends::lzip_lzo::decode_lzop(&raw)?;
            Box::new(std::io::Cursor::new(dec))
        }
        _ => {
            return Err(BucketError::UnknownFormatId(format_id.to_string()));
        }
    };
    Ok(reader)
}

enum TarOutputWriter {
    Plain(BufWriter<File>),
    Gz(GzEncoder<BufWriter<File>>),
    Zst(zstd::stream::write::Encoder<'static, BufWriter<File>>),
    Xz(XzEncoder<BufWriter<File>>),
    Bz2(BzEncoder<BufWriter<File>>),
    Bz3(Bz3Encoder<BufWriter<File>>),
    Lz4(FrameEncoder<BufWriter<File>>),
    Br(Box<brotli::CompressorWriter<BufWriter<File>>>),
    Sz(Box<snap::write::FrameEncoder<BufWriter<File>>>),
    BufferedLzip { file: BufWriter<File>, buf: Vec<u8>, level: u32 },
    BufferedLzop { file: BufWriter<File>, buf: Vec<u8> },
    BufferedZpaq { file: BufWriter<File>, buf: Vec<u8>, level: u32 },
}

impl Write for TarOutputWriter {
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
            Self::Sz(w) => w.write(buf),
            Self::BufferedLzip { buf: b, .. } => b.write(buf),
            Self::BufferedLzop { buf: b, .. } => b.write(buf),
            Self::BufferedZpaq { buf: b, .. } => b.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Gz(w) => w.flush(),
            Self::Zst(w) => w.flush(),
            Self::Xz(w) => w.flush(),
            Self::Bz2(w) => w.flush(),
            Self::Bz3(w) => w.flush(),
            Self::Lz4(w) => w.flush(),
            Self::Br(w) => w.flush(),
            Self::Sz(w) => w.flush(),
            Self::BufferedLzip { .. }
            | Self::BufferedLzop { .. }
            | Self::BufferedZpaq { .. } => Ok(()),
        }
    }
}

impl TarOutputWriter {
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
            Self::Sz(w) => {
                w.into_inner().map_err(std::io::Error::other)?.flush()?;
                Ok(())
            }
            Self::BufferedLzip { mut file, buf, level } => {
                let encoded = crate::backends::lzip_lzo::encode_lzip(&buf, level)
                    .map_err(std::io::Error::other)?;
                file.write_all(&encoded)?;
                file.flush()
            }
            Self::BufferedLzop { mut file, buf } => {
                let encoded = crate::backends::lzip_lzo::encode_lzop(&buf);
                file.write_all(&encoded)?;
                file.flush()
            }
            Self::BufferedZpaq { mut file, buf, level } => {
                let portfolio = match level {
                    0..=2 => omnizip_zpaq::Portfolio::Fast,
                    3..=5 => omnizip_zpaq::Portfolio::Default,
                    _ => omnizip_zpaq::Portfolio::Best,
                };
                let encoded = omnizip_zpaq::compress_container_with_portfolio(&buf, portfolio);
                file.write_all(&encoded)?;
                file.flush()
            }
        }
    }
}

impl ArchiveBackend for TarBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let reader = open_tar_reader(archive_path, &desc.id.0)?;
        let mut archive = Archive::new(reader);
        let mut entries = Vec::new();

        for item in archive.entries()? {
            let entry = item?;
            let header = entry.header();
            let path = entry.path()?.to_string_lossy().to_string();
            let kind = match header.entry_type() {
                EntryType::Directory => EntryKind::Directory,
                EntryType::Symlink | EntryType::Link => EntryKind::Symlink,
                EntryType::Regular | EntryType::Continuous => EntryKind::File,
                _ => EntryKind::Other,
            };

            entries.push(ArchiveEntry {
                path,
                kind,
                size: header.size().unwrap_or(0),
                compressed_size: None,
                modified: header.mtime().ok().map(|t| t as i64),
                mode: header.mode().ok(),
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
        let reader = open_tar_reader(archive_path, &desc.id.0)?;
        let mut archive = Archive::new(reader);
        archive.set_preserve_permissions(opts.preserve_permissions);
        archive.set_overwrite(opts.overwrite);

        let mut count = 0usize;
        for item in archive.entries()? {
            let mut entry = item?;
            let raw_path = entry.path()?.to_string_lossy().to_string();
            if !opts.should_extract(&raw_path) {
                continue;
            }
            let rel_path = sanitize_entry_path(&raw_path)?;
            if rel_path.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel_path);
            if !opts.overwrite && out_path.exists() && !entry.header().entry_type().is_dir() {
                return Err(BucketError::AlreadyExists(out_path));
            }
            entry.unpack_in(dest_dir)?;
            count += 1;
            opts.report_progress(&raw_path, count, None);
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
        let level = opts.level.clamp(0, 9);
        let file = BufWriter::new(File::create(archive_path)?);
        let writer = match desc.id.0.as_str() {
            "tar" => TarOutputWriter::Plain(file),
            "tar.gz" => TarOutputWriter::Gz(GzEncoder::new(file, GzCompression::new(level))),
            "tar.zst" => {
                let zstd_level = (level as i32 * 2 + 1).clamp(1, 19);
                TarOutputWriter::Zst(zstd::stream::write::Encoder::new(file, zstd_level)?)
            }
            "tar.xz" => TarOutputWriter::Xz(XzEncoder::new(file, level)),
            "tar.lzma" => {
                let lzma_opts = LzmaOptions::new_preset(level).map_err(|e| BucketError::Backend {
                    format: "tar.lzma".into(),
                    message: e.to_string(),
                })?;
                let stream = Stream::new_lzma_encoder(&lzma_opts).map_err(|e| {
                    BucketError::Backend {
                        format: "tar.lzma".into(),
                        message: e.to_string(),
                    }
                })?;
                TarOutputWriter::Xz(XzEncoder::new_stream(file, stream))
            }
            "tar.bz2" => TarOutputWriter::Bz2(BzEncoder::new(file, BzCompression::new(level))),
            "tar.bz3" => TarOutputWriter::Bz3(Bz3Encoder::new(file, BlockSize::DEFAULT)),
            "tar.lz4" => TarOutputWriter::Lz4(FrameEncoder::new(file)),
            "tar.br" => TarOutputWriter::Br(Box::new(brotli::CompressorWriter::new(file, 4096, level.clamp(0, 11), 22))),
            "tar.sz" => TarOutputWriter::Sz(Box::new(snap::write::FrameEncoder::new(file))),
            "tar.lz" => TarOutputWriter::BufferedLzip { file, buf: Vec::new(), level },
            "tar.lzo" => TarOutputWriter::BufferedLzop { file, buf: Vec::new() },
            "tar.zpaq" => TarOutputWriter::BufferedZpaq { file, buf: Vec::new(), level },
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        };

        let mut builder = Builder::new(writer);
        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;
        for (disk_path, archive_name) in items {
            if disk_path.is_dir() {
                builder.append_dir(&archive_name, &disk_path)?;
            } else {
                builder.append_path_with_name(&disk_path, &archive_name)?;
            }
            count += 1;
        }

        let inner = builder.into_inner()?;
        inner.finish()?;
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let reader = open_tar_reader(archive_path, &desc.id.0)?;
        let mut archive = Archive::new(reader);
        let mut checked = 0usize;
        let mut errors = Vec::new();

        for item in archive.entries()? {
            match item {
                Ok(mut entry) => {
                    checked += 1;
                    let name = entry
                        .path()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| format!("entry #{checked}"));
                    if let Err(e) = std::io::copy(&mut entry, &mut std::io::sink()) {
                        errors.push(format!("{name}: {e}"));
                    }
                }
                Err(e) => errors.push(e.to_string()),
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
