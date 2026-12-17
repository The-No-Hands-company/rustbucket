use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use unrar_rs::RarArchive;

pub struct RarBackend;

impl ArchiveBackend for RarBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        self.list_with_password(archive_path, desc, None)
    }

    fn list_with_password(
        &self,
        archive_path: &Path,
        desc: &FormatDescriptor,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        let file = File::open(archive_path)?;
        let mut archive = RarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: format!("{e:?}"),
        })?;
        if let Some(pw) = password {
            archive.set_password(pw);
        }

        let entries = archive
            .entries()
            .map(|e| ArchiveEntry {
                path: e.name.clone(),
                kind: if e.is_directory {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: e.unpacked_size.unwrap_or(0),
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: e.crc32,
            })
            .collect();
        Ok(entries)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let file = File::open(archive_path)?;
        let mut archive = RarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: format!("{e:?}"),
        })?;
        if let Some(pw) = &opts.password {
            archive.set_password(pw);
        }

        let metas: Vec<(String, bool)> = archive
            .entries()
            .map(|e| (e.name.clone(), e.is_directory))
            .collect();
        let mut count = 0usize;
        for (i, (raw_name, is_dir)) in metas.into_iter().enumerate() {
            if !opts.should_extract(&raw_name) {
                continue;
            }
            let rel = sanitize_entry_path(&raw_name)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel);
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
                archive
                    .by_index(i)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: format!("{e:?}"),
                    })?
                    .copy_to(&mut out)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: format!("{e:?}"),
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
        let file = File::open(archive_path)?;
        let mut archive = RarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: format!("{e:?}"),
        })?;
        if let Some(pw) = password {
            archive.set_password(pw);
        }

        let metas: Vec<(String, bool)> = archive
            .entries()
            .map(|e| (e.name.clone(), e.is_directory))
            .collect();
        let total = metas.len();
        let mut errors = Vec::new();
        for (i, (name, is_dir)) in metas.into_iter().enumerate() {
            if !is_dir {
                match archive.by_index(i) {
                    Ok(entry) => {
                        if let Err(e) = entry.copy_to(&mut std::io::sink()) {
                            errors.push(format!("{name}: {e:?}"));
                        }
                    }
                    Err(e) => errors.push(format!("{name}: {e:?}")),
                }
            }
        }

        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: total,
            ok: errors.is_empty(),
            errors,
        })
    }
}
