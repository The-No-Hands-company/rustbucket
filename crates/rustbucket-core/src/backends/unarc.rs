use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use unarc_rs::unified::{ArchiveEntryKind, ArchiveFormat, ArchiveOptions};

pub struct UnarcBackend;

fn open_unarc(
    archive_path: &Path,
    desc: &FormatDescriptor,
    password: Option<&str>,
) -> Result<unarc_rs::unified::UnifiedArchive<std::io::BufReader<File>>> {
    let mut opts = ArchiveOptions::new().with_verify_crc(true);
    if let Some(pw) = password {
        opts = opts.with_password(pw);
    }
    ArchiveFormat::open_path_with_options(archive_path, opts).map_err(|e| {
        BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        }
    })
}

impl ArchiveBackend for UnarcBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        self.list_with_password(archive_path, desc, None)
    }

    fn list_with_password(
        &self,
        archive_path: &Path,
        desc: &FormatDescriptor,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        let mut archive = open_unarc(archive_path, desc, password)?;
        let mut entries = Vec::new();
        while let Some(entry) = archive.next_entry().map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })? {
            let kind = match entry.kind() {
                ArchiveEntryKind::Directory => EntryKind::Directory,
                _ => EntryKind::File,
            };
            entries.push(ArchiveEntry {
                path: entry.name().to_string(),
                kind,
                size: entry.original_size(),
                compressed_size: Some(entry.compressed_size()),
                modified: None,
                mode: None,
                crc32: Some(entry.crc() as u32),
            });
            archive.skip(&entry).map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;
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
        let mut archive = open_unarc(archive_path, desc, opts.password.as_deref())?;
        let mut count = 0usize;

        while let Some(entry) = archive.next_entry().map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })? {
            let rel = sanitize_entry_path(entry.name())?;
            if rel.as_os_str().is_empty() || !opts.should_extract(entry.name()) {
                archive.skip(&entry).map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
                continue;
            }
            let out_path = dest_dir.join(&rel);
            if entry.is_directory() {
                std::fs::create_dir_all(&out_path)?;
                archive.skip(&entry).map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = BufWriter::new(File::create(&out_path)?);
                archive
                    .read_to(&entry, &mut out)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
            }
            count += 1;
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
        self.test_with_password(archive_path, desc, None)
    }

    fn test_with_password(
        &self,
        archive_path: &Path,
        desc: &FormatDescriptor,
        password: Option<&str>,
    ) -> Result<TestReport> {
        let mut archive = open_unarc(archive_path, desc, password)?;
        let mut checked = 0usize;
        let mut errors = Vec::new();

        loop {
            match archive.next_entry() {
                Ok(Some(entry)) => {
                    checked += 1;
                    if entry.is_directory() {
                        if let Err(e) = archive.skip(&entry) {
                            errors.push(format!("{}: {e}", entry.name()));
                        }
                    } else if let Err(e) = archive.read_to(&entry, &mut std::io::sink()) {
                        errors.push(format!("{}: {e}", entry.name()));
                    }
                }
                Ok(None) => break,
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
