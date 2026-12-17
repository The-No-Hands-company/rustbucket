use crate::backend::ArchiveBackend;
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
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use liblzma::read::XzDecoder;
use liblzma::stream::{LzmaOptions, Stream};
use liblzma::write::XzEncoder;

pub struct SingleStreamBackend;

fn inner_filename(archive_path: &Path, desc: &FormatDescriptor) -> String {
    let name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "output.bin".to_string());
    let lower = name.to_ascii_lowercase();
    for ext in &desc.extensions {
        let suffix = format!(".{ext}");
        if lower.ends_with(&suffix) && name.len() > suffix.len() {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}.out")
}

fn open_stream_reader<'a>(
    archive_path: &Path,
    format_id: &str,
) -> Result<Box<dyn Read + 'a>> {
    let file = BufReader::new(File::open(archive_path)?);
    let reader: Box<dyn Read> = match format_id {
        "gz" => Box::new(GzDecoder::new(file)),
        "zst" => Box::new(zstd::stream::read::Decoder::new(file)?),
        "xz" => Box::new(XzDecoder::new(file)),
        "lzma" => {
            let stream = Stream::new_lzma_decoder(u64::MAX).map_err(|e| BucketError::Backend {
                format: "lzma".into(),
                message: e.to_string(),
            })?;
            Box::new(XzDecoder::new_stream(file, stream))
        }
        "bz2" => Box::new(BzDecoder::new(file)),
        "bz3" => Box::new(Bz3Decoder::new(file).map_err(|e| BucketError::Backend {
            format: "bz3".into(),
            message: e.to_string(),
        })?),
        "lz4" => Box::new(FrameDecoder::new(file)),
        "br" => Box::new(brotli::Decompressor::new(file, 4096)),
        "sz" => Box::new(snap::read::FrameDecoder::new(file)),
        "zlib" => Box::new(ZlibDecoder::new(file)),
        "deflate" => Box::new(DeflateDecoder::new(file)),
        "lz" => {
            let mut raw = Vec::new();
            std::io::BufReader::new(File::open(archive_path)?).read_to_end(&mut raw)?;
            let dec = crate::backends::lzip_lzo::decode_lzip(&raw)?;
            Box::new(std::io::Cursor::new(dec))
        }
        "lzo" => {
            let mut raw = Vec::new();
            std::io::BufReader::new(File::open(archive_path)?).read_to_end(&mut raw)?;
            let dec = crate::backends::lzip_lzo::decode_lzop(&raw)?;
            Box::new(std::io::Cursor::new(dec))
        }
        other => return Err(BucketError::UnknownFormatId(other.to_string())),
    };
    Ok(reader)
}

impl ArchiveBackend for SingleStreamBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let compressed_size = std::fs::metadata(archive_path)?.len();
        let mut reader = open_stream_reader(archive_path, &desc.id.0)?;
        let size = std::io::copy(&mut reader, &mut std::io::sink())?;

        Ok(vec![ArchiveEntry {
            path: inner_filename(archive_path, desc),
            kind: EntryKind::File,
            size,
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
        let rel = sanitize_entry_path(&inner_filename(archive_path, desc))?;
        let out_path = dest_dir.join(rel);
        if out_path.exists() && !opts.overwrite {
            return Err(BucketError::AlreadyExists(out_path));
        }
        let mut reader = open_stream_reader(archive_path, &desc.id.0)?;
        let mut writer = BufWriter::new(File::create(&out_path)?);
        std::io::copy(&mut reader, &mut writer)?;
        writer.flush()?;
        Ok(1)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        if inputs.len() != 1 || inputs[0].is_dir() {
            return Err(BucketError::Backend {
                format: desc.id.0.clone(),
                message: "Single-stream formats only accept a single file input (use tar.* or zip for multiple files/directories)".into(),
            });
        }

        let level = opts.level.clamp(0, 9);
        let mut src = BufReader::new(File::open(inputs[0])?);
        let out = BufWriter::new(File::create(archive_path)?);

        match desc.id.0.as_str() {
            "gz" => {
                let mut enc = GzEncoder::new(out, GzCompression::new(level));
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "zst" => {
                let zstd_level = (level as i32 * 2 + 1).clamp(1, 19);
                let mut enc = zstd::stream::write::Encoder::new(out, zstd_level)?;
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "xz" => {
                let mut enc = XzEncoder::new(out, level);
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "lzma" => {
                let lzma_opts = LzmaOptions::new_preset(level).map_err(|e| BucketError::Backend {
                    format: "lzma".into(),
                    message: e.to_string(),
                })?;
                let stream = Stream::new_lzma_encoder(&lzma_opts).map_err(|e| {
                    BucketError::Backend {
                        format: "lzma".into(),
                        message: e.to_string(),
                    }
                })?;
                let mut enc = XzEncoder::new_stream(out, stream);
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "bz2" => {
                let mut enc = BzEncoder::new(out, BzCompression::new(level));
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "bz3" => {
                let mut enc = Bz3Encoder::new(out, BlockSize::DEFAULT);
                std::io::copy(&mut src, &mut enc)?;
                enc.flush()?;
            }
            "lz4" => {
                let mut enc = FrameEncoder::new(out);
                std::io::copy(&mut src, &mut enc)?;
                enc.finish().map_err(std::io::Error::other)?.flush()?;
            }
            "br" => {
                let quality = level.clamp(0, 11);
                let mut enc = brotli::CompressorWriter::new(out, 4096, quality, 22);
                std::io::copy(&mut src, &mut enc)?;
                enc.flush()?;
            }
            "sz" => {
                let mut enc = snap::write::FrameEncoder::new(out);
                std::io::copy(&mut src, &mut enc)?;
                enc.into_inner().map_err(std::io::Error::other)?.flush()?;
            }
            "zlib" => {
                let mut enc = ZlibEncoder::new(out, GzCompression::new(level));
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "deflate" => {
                let mut enc = DeflateEncoder::new(out, GzCompression::new(level));
                std::io::copy(&mut src, &mut enc)?;
                enc.finish()?.flush()?;
            }
            "lz" => {
                let mut raw = Vec::new();
                src.read_to_end(&mut raw)?;
                let encoded = crate::backends::lzip_lzo::encode_lzip(&raw, level)?;
                let mut w = out;
                w.write_all(&encoded)?;
                w.flush()?;
            }
            "lzo" => {
                let mut raw = Vec::new();
                src.read_to_end(&mut raw)?;
                let encoded = crate::backends::lzip_lzo::encode_lzop(&raw);
                let mut w = out;
                w.write_all(&encoded)?;
                w.flush()?;
            }
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        }

        Ok(1)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let mut reader = open_stream_reader(archive_path, &desc.id.0)?;
        let errors = match std::io::copy(&mut reader, &mut std::io::sink()) {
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
