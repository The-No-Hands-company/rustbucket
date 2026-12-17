use crate::backend::ArchiveBackend;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{ArchiveEntry, CreateOptions, ExtractOptions, TestReport};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use crate::types::EntryKind;
use std::path::Path;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use wim::{Compression, ImageIndex, OpenOptions, Wim};

pub struct WimBackend;

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl ArchiveBackend for WimBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let wim = Wim::open(archive_path, OpenOptions::default()).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;
        let info = wim.info().map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let mut entries = Vec::new();
        for idx in 1..=info.image_count {
            entries.push(ArchiveEntry {
                path: format!("image_{idx}"),
                kind: EntryKind::Directory,
                size: info.total_bytes,
                compressed_size: None,
                modified: None,
                mode: None,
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
        _opts: &ExtractOptions,
    ) -> Result<usize> {
        let mut wim = Wim::open(archive_path, OpenOptions::default()).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;
        let info = wim.info().map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let count = info.image_count.max(1);
        for idx in 1..=count {
            let target = if count == 1 {
                dest_dir.to_path_buf()
            } else {
                dest_dir.join(format!("image_{idx}"))
            };
            std::fs::create_dir_all(&target)?;
            let image_index = ImageIndex::try_from(idx).map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;
            wim.extract_image(image_index, &target)
                .map_err(|e| BucketError::Backend {
                    format: desc.id.0.clone(),
                    message: e.to_string(),
                })?;
        }
        Ok(count as usize)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        let comp = if opts.level == 0 {
            Compression::None
        } else if opts.level <= 4 {
            Compression::Xpress
        } else {
            Compression::Lzx
        };
        let mut wim = Wim::new(comp).map_err(|e| BucketError::Backend {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!(
            "rustbucket_wim_stage_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&staging)?;

        let items = collect_input_paths(inputs)?;
        let mut count = 0usize;
        let res = (|| -> Result<()> {
            for (disk_path, archive_name) in items {
                let dst = staging.join(&archive_name);
                if disk_path.is_dir() {
                    std::fs::create_dir_all(&dst)?;
                } else {
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(&disk_path, &dst)?;
                }
                count += 1;
            }
            wim.capture_image(&staging).map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;
            wim.write(archive_path).map_err(|e| BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            })?;
            Ok(())
        })();

        let _ = std::fs::remove_dir_all(&staging);
        res?;
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let mut wim = Wim::open(archive_path, OpenOptions::default()).map_err(|e| {
            BucketError::InvalidArchive {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;
        let info = wim.info().map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let errors = match wim.verify() {
            Ok(()) => Vec::new(),
            Err(e) => vec![e.to_string()],
        };
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: info.image_count as usize,
            ok: errors.is_empty(),
            errors,
        })
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
impl ArchiveBackend for WimBackend {
    fn list(&self, _archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        Err(BucketError::UnsupportedOperation {
            format: desc.id.0.clone(),
            operation: "list (Windows/Linux only)",
        })
    }

    fn extract(
        &self,
        _archive_path: &Path,
        _dest_dir: &Path,
        desc: &FormatDescriptor,
        _opts: &ExtractOptions,
    ) -> Result<usize> {
        Err(BucketError::UnsupportedOperation {
            format: desc.id.0.clone(),
            operation: "extract (Windows/Linux only)",
        })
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
            operation: "create (Windows/Linux only)",
        })
    }

    fn test(&self, _archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        Err(BucketError::UnsupportedOperation {
            format: desc.id.0.clone(),
            operation: "test (Windows/Linux only)",
        })
    }
}
