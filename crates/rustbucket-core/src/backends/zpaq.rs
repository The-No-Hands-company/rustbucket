use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use omnizip_zpaq::{Portfolio, compress_container_with_portfolio, decompress};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct ZpaqBackend;

fn inner_name(archive_path: &Path) -> String {
    let name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "output.bin".to_string());
    if name.to_ascii_lowercase().ends_with(".zpaq") && name.len() > 5 {
        name[..name.len() - 5].to_string()
    } else {
        format!("{name}.out")
    }
}

impl ArchiveBackend for ZpaqBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let data = std::fs::read(archive_path)?;
        let compressed_size = data.len() as u64;
        let raw = decompress(&data).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        Ok(vec![ArchiveEntry {
            path: inner_name(archive_path),
            kind: EntryKind::File,
            size: raw.len() as u64,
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
        let rel = sanitize_entry_path(&inner_name(archive_path))?;
        let out_path = dest_dir.join(rel);
        if out_path.exists() && !opts.overwrite {
            return Err(BucketError::AlreadyExists(out_path));
        }
        let data = std::fs::read(archive_path)?;
        let raw = decompress(&data).map_err(|e| BucketError::Backend {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut writer = BufWriter::new(File::create(&out_path)?);
        writer.write_all(&raw)?;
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
                message: "ZPAQ stream backend currently accepts a single file input".into(),
            });
        }
        let raw = std::fs::read(inputs[0])?;
        let portfolio = match opts.level {
            0..=2 => Portfolio::Fast,
            3..=5 => Portfolio::Default,
            _ => Portfolio::Best,
        };
        let encoded = compress_container_with_portfolio(&raw, portfolio);
        let mut out = BufWriter::new(File::create(archive_path)?);
        out.write_all(&encoded)?;
        out.flush()?;
        Ok(1)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let data = std::fs::read(archive_path)?;
        let errors = match decompress(&data) {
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
