use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use sevenz_rust2::{
    AesEncoderOptions, Password, SevenZArchiveEntry, SevenZMethod, SevenZReader, SevenZWriter,
};
use std::fs::File;
use std::path::Path;

pub struct SevenZipBackend;

impl ArchiveBackend for SevenZipBackend {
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
        let pw = password.map(Password::from).unwrap_or_else(Password::empty);
        let reader = SevenZReader::new(file, pw).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;

        let entries = reader
            .archive()
            .files
            .iter()
            .map(|f| ArchiveEntry {
                path: f.name.clone(),
                kind: if f.is_directory {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: f.size,
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: if f.has_crc { Some(f.crc as u32) } else { None },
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
        let password = opts
            .password
            .as_deref()
            .map(Password::from)
            .unwrap_or_else(Password::empty);
        let mut reader = SevenZReader::new(file, password).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;

        let total = reader.archive().files.len();
        let mut count = 0usize;
        reader
            .for_each_entries(|entry, data_reader| {
                if !opts.should_extract(&entry.name) {
                    return Ok(true);
                }
                let rel = sanitize_entry_path(&entry.name)
                    .map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                if rel.as_os_str().is_empty() {
                    return Ok(true);
                }
                let out_path = dest_dir.join(&rel);
                if entry.is_directory {
                    std::fs::create_dir_all(&out_path)?;
                } else {
                    if out_path.exists() && !opts.overwrite {
                        return Err(sevenz_rust2::Error::other(format!(
                            "Destination already exists: {}",
                            out_path.display()
                        )));
                    }
                    if let Some(parent) = out_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut out = File::create(&out_path)?;
                    std::io::copy(data_reader, &mut out)?;
                }
                count += 1;
                opts.report_progress(&entry.name, count, Some(total));
                Ok(true)
            })
            .map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;

        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        let mut writer = SevenZWriter::create(archive_path).map_err(|e| BucketError::Backend {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        if let Some(pw) = &opts.password {
            writer.set_content_methods(vec![
                AesEncoderOptions::new(Password::from(pw.as_str())).into(),
                SevenZMethod::LZMA2.into(),
            ]);
        }

        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;
        for (disk_path, archive_name) in items {
            writer
                .push_archive_entry(
                    SevenZArchiveEntry::from_path(&disk_path, archive_name),
                    if disk_path.is_dir() {
                        None
                    } else {
                        Some(File::open(&disk_path)?)
                    },
                )
                .map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
            count += 1;
        }

        writer.finish().map_err(|e| BucketError::Backend {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        Ok(count)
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
        let pw = password.map(Password::from).unwrap_or_else(Password::empty);
        let mut reader = SevenZReader::new(file, pw).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;

        let mut checked = 0usize;
        let mut errors = Vec::new();
        let res = reader.for_each_entries(|entry, data_reader| {
            checked += 1;
            if !entry.is_directory
                && let Err(e) = std::io::copy(data_reader, &mut std::io::sink())
            {
                errors.push(format!("{}: {}", entry.name, e));
            }
            Ok(true)
        });
        if let Err(e) = res {
            errors.push(e.to_string());
        }

        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: checked,
            ok: errors.is_empty(),
            errors,
        })
    }
}
