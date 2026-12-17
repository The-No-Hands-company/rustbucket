use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use ext4_view::{Ext4, Ext4Read};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct Ext4Backend;

struct FileExt4Reader(std::sync::Mutex<File>);

impl Ext4Read for FileExt4Reader {
    fn read(
        &mut self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        let mut f = self.0.lock().unwrap();
        f.seek(SeekFrom::Start(start_byte))?;
        f.read_exact(dst)?;
        Ok(())
    }
}

fn walk_ext4(fs: &Ext4, dir_path: &str, out: &mut Vec<ArchiveEntry>) -> Result<()> {
    let iter = fs
        .read_dir(dir_path)
        .map_err(|e| BucketError::InvalidArchive {
            format: "ext4".into(),
            message: e.to_string(),
        })?;

    for item_res in iter {
        let item = item_res.map_err(|e| BucketError::InvalidArchive {
            format: "ext4".into(),
            message: e.to_string(),
        })?;
        let name = item.file_name().as_str().map_err(|e| BucketError::Backend {
            format: "ext4".into(),
            message: e.to_string(),
        })?;
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full = if dir_path == "/" {
            name.to_string()
        } else {
            format!("{}/{}", dir_path.trim_start_matches('/'), name)
        };
        let abs_path = format!("/{full}");
        let meta = fs.metadata(&abs_path).map_err(|e| BucketError::Backend {
            format: "ext4".into(),
            message: e.to_string(),
        })?;

        if meta.is_dir() {
            out.push(ArchiveEntry {
                path: full,
                kind: EntryKind::Directory,
                size: 0,
                compressed_size: None,
                modified: None,
                mode: Some(meta.mode() as u32),
                crc32: None,
            });
            walk_ext4(fs, &abs_path, out)?;
        } else {
            out.push(ArchiveEntry {
                path: full,
                kind: if meta.is_symlink() {
                    EntryKind::Symlink
                } else {
                    EntryKind::File
                },
                size: meta.len(),
                compressed_size: None,
                modified: None,
                mode: Some(meta.mode() as u32),
                crc32: None,
            });
        }
    }
    Ok(())
}

fn open_ext4(archive_path: &Path, desc: &FormatDescriptor) -> Result<Ext4> {
    let file = File::open(archive_path)?;
    Ext4::load(Box::new(FileExt4Reader(std::sync::Mutex::new(file)))).map_err(|e| {
        BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        }
    })
}

impl ArchiveBackend for Ext4Backend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let fs = open_ext4(archive_path, desc)?;
        let mut entries = Vec::new();
        walk_ext4(&fs, "/", &mut entries)?;
        Ok(entries)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let fs = open_ext4(archive_path, desc)?;
        let mut entries = Vec::new();
        walk_ext4(&fs, "/", &mut entries)?;

        let mut count = 0usize;
        for entry in entries {
            if !opts.should_extract(&entry.path) {
                continue;
            }
            let rel = sanitize_entry_path(&entry.path)?;
            let out_path = dest_dir.join(&rel);
            match entry.kind {
                EntryKind::Directory => {
                    std::fs::create_dir_all(&out_path)?;
                    count += 1;
                }
                EntryKind::File => {
                    if out_path.exists() && !opts.overwrite {
                        return Err(BucketError::AlreadyExists(out_path));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let data = fs
                        .read(&format!("/{}", entry.path))
                        .map_err(|e| BucketError::Backend {
                            format: desc.id.0.clone(),
                            message: e.to_string(),
                        })?;
                    let mut out = BufWriter::new(File::create(&out_path)?);
                    out.write_all(&data)?;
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
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
