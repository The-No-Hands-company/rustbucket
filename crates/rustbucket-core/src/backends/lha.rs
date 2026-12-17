use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

pub struct LhaBackend;

impl ArchiveBackend for LhaBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let mut reader = delharc::parse_file(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut entries = Vec::new();

        loop {
            let hdr = reader.header();
            let path = hdr.parse_pathname().to_string_lossy().to_string();
            entries.push(ArchiveEntry {
                path,
                kind: if hdr.is_directory() {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: hdr.original_size,
                compressed_size: Some(hdr.compressed_size),
                modified: None,
                mode: None,
                crc32: Some(hdr.file_crc as u32),
            });
            if !reader.next_file().map_err(|e| BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })? {
                break;
            }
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
        let mut reader = delharc::parse_file(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut count = 0usize;

        loop {
            let hdr = reader.header();
            let raw_name = hdr.parse_pathname().to_string_lossy().to_string();
            let rel = sanitize_entry_path(&raw_name)?;
            if !rel.as_os_str().is_empty() && opts.should_extract(&raw_name) {
                let out_path = dest_dir.join(&rel);
                if hdr.is_directory() {
                    std::fs::create_dir_all(&out_path)?;
                } else if reader.is_decoder_supported() {
                    if out_path.exists() && !opts.overwrite {
                        return Err(BucketError::AlreadyExists(out_path));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut out = BufWriter::new(File::create(&out_path)?);
                    std::io::copy(&mut reader, &mut out)?;
                }
                count += 1;
            }
            if !reader.next_file().map_err(|e| BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })? {
                break;
            }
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
        let mut reader = delharc::parse_file(archive_path).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut checked = 0usize;
        let mut errors = Vec::new();

        loop {
            checked += 1;
            let name = reader.header().parse_pathname().to_string_lossy().to_string();
            if !reader.header().is_directory()
                && reader.is_decoder_supported()
                && let Err(e) = std::io::copy(&mut reader, &mut std::io::sink())
            {
                errors.push(format!("{name}: {e}"));
            }
            match reader.next_file() {
                Ok(true) => {}
                Ok(false) => break,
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
