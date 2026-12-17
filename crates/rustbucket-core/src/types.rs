use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Kind of an entry inside an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Metadata for a single entry inside an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub compressed_size: Option<u64>,
    /// Unix timestamp in seconds, if available.
    pub modified: Option<i64>,
    /// Unix mode / permissions, if available.
    pub mode: Option<u32>,
    pub crc32: Option<u32>,
}

/// High-level summary of an archive file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub format_id: String,
    pub format_name: String,
    pub entry_count: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub total_uncompressed_size: u64,
    pub archive_file_size: u64,
}

/// Options controlling archive extraction.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub overwrite: bool,
    pub preserve_permissions: bool,
    /// Optional password for encrypted archives (e.g. ZIP AES, 7z AES-256, RAR).
    pub password: Option<String>,
    /// If `Some`, only extract entries whose path matches one of these prefixes/exact paths.
    pub only_entries: Option<Vec<String>>,
    /// Optional channel for live per-entry progress updates.
    pub progress_tx: Option<std::sync::mpsc::Sender<ProgressEvent>>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            overwrite: true,
            preserve_permissions: true,
            password: None,
            only_entries: None,
            progress_tx: None,
        }
    }
}

impl ExtractOptions {
    /// Returns `true` if `entry_path` should be extracted under these options.
    pub fn should_extract(&self, entry_path: &str) -> bool {
        let Some(filter) = &self.only_entries else {
            return true;
        };
        if filter.is_empty() {
            return true;
        }
        let norm = entry_path.replace('\\', "/");
        let norm_trimmed = norm.trim_end_matches('/');
        filter.iter().any(|f| {
            let f_norm = f.replace('\\', "/");
            let f_trimmed = f_norm.trim_end_matches('/');
            norm_trimmed == f_trimmed
                || norm_trimmed.starts_with(&format!("{f_trimmed}/"))
        })
    }
}

/// Options controlling archive creation.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// Compression level (0-9, backend-mapped).
    pub level: u32,
    /// Optional explicit format ID override (e.g. "tar.zst", "zip").
    pub format_override: Option<String>,
    /// Optional password for creating encrypted archives (ZIP AES-256, 7z AES-256).
    pub password: Option<String>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            level: 6,
            format_override: None,
            password: None,
        }
    }
}

/// Result of testing an archive's integrity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReport {
    pub format_id: String,
    pub entries_checked: usize,
    pub ok: bool,
    pub errors: Vec<String>,
}

/// Comparison result between two archives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveDiff {
    pub only_in_first: Vec<String>,
    pub only_in_second: Vec<String>,
    pub modified: Vec<String>,
    pub identical_count: usize,
}

/// Progress callback payload for long-running operations.
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub current_item: String,
    pub completed: usize,
    pub total: Option<usize>,
}

impl ExtractOptions {
    pub fn report_progress(&self, item: impl Into<String>, completed: usize, total: Option<usize>) {
        if let Some(tx) = &self.progress_tx {
            let _ = tx.send(ProgressEvent {
                current_item: item.into(),
                completed,
                total,
            });
        }
    }
}

/// Sanitizes an archive entry path to prevent Zip Slip / path traversal.
pub fn sanitize_entry_path(raw: &str) -> crate::error::Result<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for component in std::path::Path::new(&normalized).components() {
        match component {
            std::path::Component::Normal(part) => clean.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(crate::error::BucketError::UnsafePath(raw.to_string()));
            }
        }
    }
    Ok(clean)
}
