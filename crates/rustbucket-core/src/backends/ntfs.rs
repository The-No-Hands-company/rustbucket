use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use ntfs::{Ntfs, NtfsFile};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;

pub struct NtfsBackend;

fn walk_ntfs_dir<T: Read + Seek>(
    ntfs: &Ntfs,
    fs: &mut T,
    dir: &NtfsFile<'_>,
    prefix: &str,
    out: &mut Vec<(ArchiveEntry, u64)>,
) -> Result<()> {
    let index = dir.directory_index(fs).map_err(|e| BucketError::InvalidArchive {
        format: "ntfs".into(),
        message: e.to_string(),
    })?;
    let mut iter = index.entries();
    while let Some(entry_res) = iter.next(fs) {
        let entry = entry_res.map_err(|e| BucketError::InvalidArchive {
            format: "ntfs".into(),
            message: e.to_string(),
        })?;
        let Some(Ok(key)) = entry.key() else {
            continue;
        };
        let name = key.name().to_string_lossy();
        if name == "." || name == ".." || name.is_empty() || name.starts_with('$') {
            continue;
        }
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let file_ref = entry.file_reference();
        let child = file_ref.to_file(ntfs, fs).map_err(|e| BucketError::Backend {
            format: "ntfs".into(),
            message: e.to_string(),
        })?;
        let record_num = child.file_record_number();
        if child.is_directory() {
            out.push((
                ArchiveEntry {
                    path: full.clone(),
                    kind: EntryKind::Directory,
                    size: 0,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                },
                record_num,
            ));
            walk_ntfs_dir(ntfs, fs, &child, &full, out)?;
        } else {
            let size = match child.data(fs, "") {
                Some(Ok(item)) => item
                    .to_attribute()
                    .ok()
                    .map(|attr| attr.value_length())
                    .unwrap_or(0),
                _ => 0,
            };
            out.push((
                ArchiveEntry {
                    path: full,
                    kind: EntryKind::File,
                    size,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                },
                record_num,
            ));
        }
    }
    Ok(())
}

impl ArchiveBackend for NtfsBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let mut fs = BufReader::new(File::open(archive_path)?);
        let ntfs = Ntfs::new(&mut fs).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let root = ntfs.root_directory(&mut fs).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut items = Vec::new();
        walk_ntfs_dir(&ntfs, &mut fs, &root, "", &mut items)?;
        Ok(items.into_iter().map(|(e, _)| e).collect())
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let mut fs = BufReader::new(File::open(archive_path)?);
        let ntfs = Ntfs::new(&mut fs).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let root = ntfs.root_directory(&mut fs).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let mut items = Vec::new();
        walk_ntfs_dir(&ntfs, &mut fs, &root, "", &mut items)?;

        let mut count = 0usize;
        let mut buf = [0u8; 32 * 1024];
        for (entry, record_num) in items {
            if !opts.should_extract(&entry.path) {
                continue;
            }
            let rel = sanitize_entry_path(&entry.path)?;
            let out_path = dest_dir.join(&rel);
            if entry.kind == EntryKind::Directory {
                std::fs::create_dir_all(&out_path)?;
                count += 1;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let file = ntfs.file(&mut fs, record_num).map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
                if let Some(Ok(data_item)) = file.data(&mut fs, "") {
                    let attr = data_item.to_attribute().map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                    let mut val = attr.value(&mut fs).map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                    let mut out = BufWriter::new(File::create(&out_path)?);
                    loop {
                        let n = ntfs::NtfsReadSeek::read(&mut val, &mut fs, &mut buf).map_err(
                            |e| BucketError::Backend {
                                format: desc.id.0.clone(),
                                message: e.to_string(),
                            },
                        )?;
                        if n == 0 {
                            break;
                        }
                        out.write_all(&buf[..n])?;
                    }
                    count += 1;
                }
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
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
