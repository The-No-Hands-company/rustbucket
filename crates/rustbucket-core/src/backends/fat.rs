use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use fatfs::{Dir, FileSystem, FsOptions, ReadWriteSeek};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;

pub struct FatBackend;

fn walk_fat_dir<T: ReadWriteSeek>(
    dir: Dir<'_, T>,
    prefix: &str,
    out: &mut Vec<ArchiveEntry>,
) -> Result<()> {
    for entry_res in dir.iter() {
        let entry = entry_res.map_err(|e| BucketError::InvalidArchive {
            format: "fat".into(),
            message: format!("{e:?}"),
        })?;
        let name = entry.file_name();
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if entry.is_dir() {
            out.push(ArchiveEntry {
                path: full.clone(),
                kind: EntryKind::Directory,
                size: 0,
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            });
            walk_fat_dir(entry.to_dir(), &full, out)?;
        } else {
            out.push(ArchiveEntry {
                path: full,
                kind: EntryKind::File,
                size: entry.len(),
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            });
        }
    }
    Ok(())
}

fn extract_fat_dir<T: ReadWriteSeek>(
    dir: Dir<'_, T>,
    prefix: &str,
    dest_dir: &Path,
    opts: &ExtractOptions,
    count: &mut usize,
) -> Result<()> {
    for entry_res in dir.iter() {
        let entry = entry_res.map_err(|e| BucketError::InvalidArchive {
            format: "fat".into(),
            message: format!("{e:?}"),
        })?;
        let name = entry.file_name();
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if entry.is_dir() {
            if opts.should_extract(&full) {
                let rel = sanitize_entry_path(&full)?;
                std::fs::create_dir_all(dest_dir.join(rel))?;
                *count += 1;
            }
            extract_fat_dir(entry.to_dir(), &full, dest_dir, opts, count)?;
        } else if opts.should_extract(&full) {
            let rel = sanitize_entry_path(&full)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut f = entry.to_file();
            let mut out = BufWriter::new(File::create(&out_path)?);
            let mut buf = [0u8; 32 * 1024];
            loop {
                let n = f.read(&mut buf).map_err(|e| BucketError::Backend {
                    format: "fat".into(),
                    message: format!("{e:?}"),
                })?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
            }
            *count += 1;
        }
    }
    Ok(())
}

impl ArchiveBackend for FatBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = File::open(archive_path)?;
        let fs = FileSystem::new(file, FsOptions::new()).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: format!("{e:?}"),
        })?;
        let mut entries = Vec::new();
        walk_fat_dir(fs.root_dir(), "", &mut entries)?;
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
        let fs = FileSystem::new(file, FsOptions::new()).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: format!("{e:?}"),
        })?;
        let mut count = 0usize;
        extract_fat_dir(fs.root_dir(), "", dest_dir, opts, &mut count)?;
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
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
