use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct TnefBackend;

struct TnefItem {
    name: String,
    data: Vec<u8>,
}

fn parse_tnef(path: &Path, desc: &FormatDescriptor) -> Result<Vec<TnefItem>> {
    let raw = std::fs::read(path)?;
    let reader = tnef::TnefReader::new(&raw).map_err(|e| BucketError::InvalidArchive {
        format: desc.id.0.clone(),
        message: e.to_string(),
    })?;

    let mut items = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_data: Option<Vec<u8>> = None;

    for attr_res in reader {
        let (id, data) = attr_res.map_err(|e| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: e.to_string(),
        })?;
        let id_str = format!("{id:?}");
        if id_str.contains("Title") {
            let title = String::from_utf8_lossy(data)
                .trim_end_matches('\0')
                .to_string();
            if !title.is_empty() {
                current_name = Some(title);
            }
        } else if id_str.contains("RendData") {
            if let Some(d) = current_data.take() {
                let idx = items.len();
                items.push(TnefItem {
                    name: current_name
                        .take()
                        .unwrap_or_else(|| format!("attachment_{idx}.bin")),
                    data: d,
                });
            }
            current_name = None;
        } else if id_str.contains("Data") {
            current_data = Some(data.to_vec());
        }
    }
    if let Some(d) = current_data {
        let idx = items.len();
        items.push(TnefItem {
            name: current_name.unwrap_or_else(|| format!("attachment_{idx}.bin")),
            data: d,
        });
    }
    Ok(items)
}

impl ArchiveBackend for TnefBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let items = parse_tnef(archive_path, desc)?;
        Ok(items
            .into_iter()
            .map(|i| ArchiveEntry {
                path: i.name,
                kind: EntryKind::File,
                size: i.data.len() as u64,
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            })
            .collect())
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let items = parse_tnef(archive_path, desc)?;
        let mut count = 0usize;
        for item in items {
            if !opts.should_extract(&item.name) {
                continue;
            }
            let rel = sanitize_entry_path(&item.name)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            out.write_all(&item.data)?;
            count += 1;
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
        let items = parse_tnef(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: items.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
