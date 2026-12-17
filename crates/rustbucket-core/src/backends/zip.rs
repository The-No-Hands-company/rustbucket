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
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

pub struct ZipBackend;

impl ArchiveBackend for ZipBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let mut archive = ZipArchive::new(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut entries = Vec::with_capacity(archive.len());
        for i in 0..archive.len() {
            let entry = archive.by_index(i).map_err(|e| BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;

            let kind = if entry.is_dir() {
                EntryKind::Directory
            } else if entry.is_symlink() {
                EntryKind::Symlink
            } else {
                EntryKind::File
            };

            let modified = entry.last_modified().and_then(|dt| {
                chrono::NaiveDate::from_ymd_opt(dt.year() as i32, dt.month() as u32, dt.day() as u32)
                    .and_then(|d| {
                        d.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32)
                    })
                    .map(|ndt| ndt.and_utc().timestamp())
            });

            entries.push(ArchiveEntry {
                path: entry.name().to_string(),
                kind,
                size: entry.size(),
                compressed_size: Some(entry.compressed_size()),
                modified,
                mode: entry.unix_mode(),
                crc32: Some(entry.crc32()),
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
        let mut archive = ZipArchive::new(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let total = archive.len();
        let mut count = 0usize;
        for i in 0..total {
            let mut entry = if let Some(pw) = &opts.password {
                archive
                    .by_index_decrypt(i, pw.as_bytes())
                    .map_err(|e| BucketError::InvalidArchive {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?
            } else {
                archive.by_index(i).map_err(|e| BucketError::InvalidArchive {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?
            };

            if !opts.should_extract(entry.name()) {
                continue;
            }
            let rel_path = sanitize_entry_path(entry.name())?;
            if rel_path.as_os_str().is_empty() {
                continue;
            }
            let out_path = dest_dir.join(&rel_path);

            if entry.is_dir() {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut outfile = BufWriter::new(File::create(&out_path)?);
                std::io::copy(&mut entry, &mut outfile)?;
            }
            count += 1;
            opts.report_progress(entry.name(), count, Some(total));
        }
        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        let file = BufWriter::new(File::create(archive_path)?);
        let mut writer = ZipWriter::new(file);

        let level = opts.level.clamp(0, 9) as i64;
        let method = if level == 0 {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        let mut file_opts = SimpleFileOptions::default()
            .compression_method(method)
            .compression_level(if level == 0 { None } else { Some(level) });
        if let Some(pw) = &opts.password {
            file_opts = file_opts.with_aes_encryption(AesMode::Aes256, pw);
        }

        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;
        for (disk_path, archive_name) in items {
            if disk_path.is_dir() {
                let dir_name = if archive_name.ends_with('/') {
                    archive_name
                } else {
                    format!("{archive_name}/")
                };
                writer
                    .add_directory(dir_name, file_opts)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
            } else {
                writer
                    .start_file(archive_name, file_opts)
                    .map_err(|e| BucketError::Backend {
                        format: desc.id.0.clone(),
                        message: e.to_string(),
                    })?;
                let mut src = BufReader::new(File::open(&disk_path)?);
                std::io::copy(&mut src, &mut writer)?;
            }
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
        let file = BufReader::new(File::open(archive_path)?);
        let mut archive = ZipArchive::new(file).map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut errors = Vec::new();
        let total = archive.len();
        for i in 0..total {
            let res = if let Some(pw) = password {
                archive.by_index_decrypt(i, pw.as_bytes())
            } else {
                archive.by_index(i)
            };
            match res {
                Ok(mut entry) => {
                    if let Err(e) = std::io::copy(&mut entry, &mut std::io::sink()) {
                        errors.push(format!("{}: {}", entry.name(), e));
                    }
                }
                Err(e) => errors.push(format!("entry #{i}: {e}")),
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
