use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use backhand::{FilesystemReader, FilesystemWriter, InnerNode, NodeHeader};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;

pub struct SquashfsBackend;

impl ArchiveBackend for SquashfsBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let fs = FilesystemReader::from_reader(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut entries = Vec::new();
        for node in fs.files() {
            let path = node.fullpath.to_string_lossy().trim_start_matches('/').to_string();
            if path.is_empty() {
                continue;
            }
            let (kind, size) = match &node.inner {
                InnerNode::Dir(_) => (EntryKind::Directory, 0),
                InnerNode::Symlink(_) => (EntryKind::Symlink, 0),
                InnerNode::File(f) => (EntryKind::File, f.file_len() as u64),
                _ => (EntryKind::Other, 0),
            };
            entries.push(ArchiveEntry {
                path,
                kind,
                size,
                compressed_size: None,
                modified: Some(node.header.mtime as i64),
                mode: Some(node.header.permissions as u32),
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
        let file = BufReader::new(File::open(archive_path)?);
        let fs = FilesystemReader::from_reader(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut count = 0usize;
        for node in fs.files() {
            let raw_path = node.fullpath.to_string_lossy().trim_start_matches('/').to_string();
            if raw_path.is_empty() || !opts.should_extract(&raw_path) {
                continue;
            }
            let rel = sanitize_entry_path(&raw_path)?;
            let out_path = dest_dir.join(&rel);
            match &node.inner {
                InnerNode::Dir(_) => {
                    std::fs::create_dir_all(&out_path)?;
                    count += 1;
                }
                InnerNode::File(f) => {
                    if out_path.exists() && !opts.overwrite {
                        return Err(BucketError::AlreadyExists(out_path));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut reader = fs.file(f).reader();
                    let mut out = BufWriter::new(File::create(&out_path)?);
                    std::io::copy(&mut reader, &mut out)?;
                    count += 1;
                }
                _ => {}
            }
        }
        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        _opts: &CreateOptions,
    ) -> Result<usize> {
        let mut writer = FilesystemWriter::default();
        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;
        let hdr = NodeHeader::default();

        for (disk_path, archive_name) in items {
            let sq_path = format!("/{archive_name}");
            if disk_path.is_dir() {
                writer.push_dir(&sq_path, hdr).map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
            } else {
                writer
                    .push_file_from_path(&disk_path, &sq_path, hdr)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
            }
            count += 1;
        }

        let mut out = BufWriter::new(File::create(archive_path)?);
        writer.write(&mut out).map_err(|e| BucketError::Backend {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let file = BufReader::new(File::open(archive_path)?);
        let fs = FilesystemReader::from_reader(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut checked = 0usize;
        let mut errors = Vec::new();
        for node in fs.files() {
            if let InnerNode::File(f) = &node.inner {
                checked += 1;
                let mut reader = fs.file(f).reader();
                if let Err(e) = std::io::copy(&mut reader, &mut std::io::sink()) {
                    errors.push(format!("{}: {e}", node.fullpath.display()));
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
