use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use serde_json::{Map, Value, json};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct AsarBackend;

struct AsarItem {
    path: String,
    is_dir: bool,
    offset: u64,
    size: u64,
}

fn read_asar_header(file: &mut File) -> Result<(u64, Value)> {
    let mut hdr = [0u8; 16];
    file.read_exact(&mut hdr)?;
    let _size_field = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let json_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    let payload_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    let data_base = 12 + payload_size;

    let mut json_buf = vec![0u8; json_len];
    file.read_exact(&mut json_buf)?;
    let val: Value = serde_json::from_slice(&json_buf).map_err(|e| BucketError::InvalidArchive {
        format: "asar".into(),
        message: e.to_string(),
    })?;
    Ok((data_base, val))
}

fn walk_asar_tree(node: &Value, prefix: &str, out: &mut Vec<AsarItem>) {
    let Some(files) = node.get("files").and_then(|v| v.as_object()) else {
        return;
    };
    for (name, child) in files {
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if child.get("files").is_some() {
            out.push(AsarItem {
                path: full.clone(),
                is_dir: true,
                offset: 0,
                size: 0,
            });
            walk_asar_tree(child, &full, out);
        } else {
            let size = child.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let offset = child
                .get("offset")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            out.push(AsarItem {
                path: full,
                is_dir: false,
                offset,
                size,
            });
        }
    }
}

fn insert_asar_entry(root: &mut Map<String, Value>, parts: &[&str], offset: u64, size: u64) {
    if parts.is_empty() {
        return;
    }
    let files = root
        .entry("files")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .unwrap();

    if parts.len() == 1 {
        files.insert(
            parts[0].to_string(),
            json!({ "size": size, "offset": offset.to_string() }),
        );
    } else {
        let sub = files
            .entry(parts[0].to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .unwrap();
        insert_asar_entry(sub, &parts[1..], offset, size);
    }
}

impl ArchiveBackend for AsarBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let mut file = File::open(archive_path)?;
        let (_, tree) = read_asar_header(&mut file)?;
        let mut items = Vec::new();
        walk_asar_tree(&tree, "", &mut items);
        Ok(items
            .into_iter()
            .map(|i| ArchiveEntry {
                path: i.path,
                kind: if i.is_dir {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: i.size,
                compressed_size: Some(i.size),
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
        _desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let mut file = File::open(archive_path)?;
        let (data_base, tree) = read_asar_header(&mut file)?;
        let mut items = Vec::new();
        walk_asar_tree(&tree, "", &mut items);

        let mut count = 0usize;
        for item in items {
            if !opts.should_extract(&item.path) {
                continue;
            }
            let rel = sanitize_entry_path(&item.path)?;
            let out_path = dest_dir.join(rel);
            if item.is_dir {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                file.seek(SeekFrom::Start(data_base + item.offset))?;
                let mut buf = vec![0u8; item.size as usize];
                file.read_exact(&mut buf)?;
                let mut out = BufWriter::new(File::create(&out_path)?);
                out.write_all(&buf)?;
            }
            count += 1;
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
        let items = collect_input_paths(inputs)?;
        let mut root_map = Map::new();
        let mut payload = Vec::new();
        let mut count = 0usize;

        for (disk_path, archive_name) in items {
            if disk_path.is_dir() {
                continue;
            }
            let data = std::fs::read(&disk_path)?;
            let offset = payload.len() as u64;
            let size = data.len() as u64;
            payload.extend_from_slice(&data);
            let norm = archive_name.replace('\\', "/");
            let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
            insert_asar_entry(&mut root_map, &parts, offset, size);
            count += 1;
        }

        let json_bytes = serde_json::to_vec(&Value::Object(root_map)).map_err(|e| {
            BucketError::Backend {
                format: desc.id.0.clone(),
                message: e.to_string(),
            }
        })?;
        let json_len = json_bytes.len() as u32;
        let padded_len = (json_len + 3) & !3;
        let pad = (padded_len - json_len) as usize;

        let mut out = BufWriter::new(File::create(archive_path)?);
        out.write_all(&4u32.to_le_bytes())?;
        out.write_all(&(padded_len + 8).to_le_bytes())?;
        out.write_all(&(padded_len + 4).to_le_bytes())?;
        out.write_all(&json_len.to_le_bytes())?;
        out.write_all(&json_bytes)?;
        for _ in 0..pad {
            out.write_all(&[0])?;
        }
        out.write_all(&payload)?;
        out.flush()?;
        Ok(count)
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
