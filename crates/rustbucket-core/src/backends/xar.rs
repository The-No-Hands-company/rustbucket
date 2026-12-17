use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;
use xara::{XarArchive, XarFileType};

pub struct XarBackend;

impl ArchiveBackend for XarBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let xar = XarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let entries = xar
            .files()
            .iter()
            .map(|f| ArchiveEntry {
                path: f.path.clone(),
                kind: match f.file_type {
                    XarFileType::Directory => EntryKind::Directory,
                    XarFileType::Symlink => EntryKind::Symlink,
                    XarFileType::File => EntryKind::File,
                },
                size: f.data.as_ref().map(|d| d.size).unwrap_or(0),
                compressed_size: f.data.as_ref().map(|d| d.length),
                modified: None,
                mode: None,
                crc32: None,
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
        let file = BufReader::new(File::open(archive_path)?);
        let mut xar = XarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let files = xar.files().to_vec();

        let mut count = 0usize;
        for f in files {
            if !opts.should_extract(&f.path) {
                continue;
            }
            let rel = sanitize_entry_path(&f.path)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel);
            match f.file_type {
                XarFileType::Directory => {
                    std::fs::create_dir_all(&out_path)?;
                    count += 1;
                }
                XarFileType::File => {
                    if out_path.exists() && !opts.overwrite {
                        return Err(BucketError::AlreadyExists(out_path));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut out = BufWriter::new(File::create(&out_path)?);
                    xar.read_file_to(&f, &mut out)
                        .map_err(|e| BucketError::Backend {
                            format: desc.id.0.clone(),
                            message: e.to_string(),
                        })?;
                    count += 1;
                }
                _ => {}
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
        let file = BufReader::new(File::open(archive_path)?);
        let mut xar = XarArchive::open(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let files = xar.files().to_vec();
        let mut checked = 0usize;
        let mut errors = Vec::new();
        for f in files {
            if f.file_type == XarFileType::File {
                checked += 1;
                if let Err(e) = xar.read_file_to(&f, &mut std::io::sink()) {
                    errors.push(format!("{}: {e}", f.path));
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
