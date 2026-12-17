use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;

pub struct ArBackend;

impl ArchiveBackend for ArBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let mut archive = ar::Archive::new(file);
        let mut entries = Vec::new();

        while let Some(entry_res) = archive.next_entry() {
            let entry = entry_res?;
            let header = entry.header();
            let path = String::from_utf8_lossy(header.identifier()).to_string();
            entries.push(ArchiveEntry {
                path,
                kind: EntryKind::File,
                size: header.size(),
                compressed_size: None,
                modified: Some(header.mtime() as i64),
                mode: Some(header.mode()),
                crc32: None,
            });
        }
        Ok(entries)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        _desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let file = BufReader::new(File::open(archive_path)?);
        let mut archive = ar::Archive::new(file);
        let mut count = 0usize;

        while let Some(entry_res) = archive.next_entry() {
            let mut entry = entry_res?;
            let raw_name = String::from_utf8_lossy(entry.header().identifier()).to_string();
            if !opts.should_extract(&raw_name) {
                continue;
            }
            let rel = sanitize_entry_path(&raw_name)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            std::io::copy(&mut entry, &mut out)?;
            count += 1;
        }
        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        _desc: &FormatDescriptor,
        _opts: &CreateOptions,
    ) -> Result<usize> {
        let file = BufWriter::new(File::create(archive_path)?);
        let mut builder = ar::Builder::new(file);
        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;

        for (disk_path, archive_name) in items {
            if disk_path.is_dir() {
                continue;
            }
            let mut f = File::open(&disk_path)?;
            builder.append_file(archive_name.as_bytes(), &mut f)?;
            count += 1;
        }
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let file = BufReader::new(File::open(archive_path)?);
        let mut archive = ar::Archive::new(file);
        let mut checked = 0usize;
        let mut errors = Vec::new();

        while let Some(entry_res) = archive.next_entry() {
            match entry_res {
                Ok(mut entry) => {
                    checked += 1;
                    let name = String::from_utf8_lossy(entry.header().identifier()).to_string();
                    if let Err(e) = std::io::copy(&mut entry, &mut std::io::sink()) {
                        errors.push(format!("{name}: {e}"));
                    }
                }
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
