use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;

pub struct CfbBackend;

impl ArchiveBackend for CfbBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let comp = cfb::CompoundFile::open(file)?;
        let mut entries = Vec::new();
        let mut cab_streams = Vec::new();

        for entry in comp.walk() {
            let path = entry.path().to_string_lossy().trim_start_matches('/').to_string();
            if path.is_empty() {
                continue;
            }
            if entry.is_stream() && entry.len() >= 4 {
                cab_streams.push(path.clone());
            }
            entries.push(ArchiveEntry {
                path,
                kind: if entry.is_storage() {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: entry.len(),
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            });
        }

        // Check if any stream is an embedded Microsoft Cabinet (common in .msi)
        let mut comp_mut = cfb::CompoundFile::open(BufReader::new(File::open(archive_path)?))?;
        for s_path in cab_streams {
            if let Ok(mut stream) = comp_mut.open_stream(format!("/{s_path}")) {
                let mut magic = [0u8; 4];
                if std::io::Read::read_exact(&mut stream, &mut magic).is_ok() && &magic == b"MSCF" {
                    let mut cab_bytes = magic.to_vec();
                    if std::io::Read::read_to_end(&mut stream, &mut cab_bytes).is_ok()
                        && let Ok(cabinet) = cab::Cabinet::new(std::io::Cursor::new(cab_bytes))
                    {
                        for folder in cabinet.folder_entries() {
                            for f in folder.file_entries() {
                                entries.push(ArchiveEntry {
                                    path: format!("{s_path}.cab/{}", f.name()),
                                    kind: EntryKind::File,
                                    size: f.uncompressed_size() as u64,
                                    compressed_size: None,
                                    modified: None,
                                    mode: None,
                                    crc32: None,
                                });
                            }
                        }
                    }
                }
            }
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
        let mut comp = cfb::CompoundFile::open(file)?;
        let items: Vec<(String, bool)> = comp
            .walk()
            .filter_map(|e| {
                let p = e.path().to_string_lossy().trim_start_matches('/').to_string();
                if p.is_empty() {
                    None
                } else {
                    Some((p, e.is_storage()))
                }
            })
            .collect();

        let mut count = 0usize;
        for (raw_path, is_dir) in items {
            let mut extracted_cab = false;
            if !is_dir && let Ok(mut stream) = comp.open_stream(format!("/{raw_path}")) {
                let mut magic = [0u8; 4];
                if std::io::Read::read_exact(&mut stream, &mut magic).is_ok() && &magic == b"MSCF" {
                    let mut cab_bytes = magic.to_vec();
                    if std::io::Read::read_to_end(&mut stream, &mut cab_bytes).is_ok()
                        && let Ok(mut cabinet) = cab::Cabinet::new(std::io::Cursor::new(cab_bytes))
                    {
                        let names: Vec<String> = cabinet
                            .folder_entries()
                            .flat_map(|folder| folder.file_entries().map(|f| f.name().to_string()))
                            .collect();
                        for f_name in names {
                            let full_virtual = format!("{raw_path}.cab/{f_name}");
                            if !opts.should_extract(&full_virtual) {
                                continue;
                            }
                            let rel = sanitize_entry_path(&full_virtual)?;
                            let out_path = dest_dir.join(rel);
                            if let Some(parent) = out_path.parent() {
                                std::fs::create_dir_all(parent)?;
                            }
                            let mut r = cabinet.read_file(&f_name)?;
                            let mut out = BufWriter::new(File::create(&out_path)?);
                            std::io::copy(&mut r, &mut out)?;
                            count += 1;
                            extracted_cab = true;
                        }
                    }
                }
            }
            if extracted_cab || !opts.should_extract(&raw_path) {
                continue;
            }
            let rel = sanitize_entry_path(&raw_path)?;
            let out_path = dest_dir.join(&rel);
            if is_dir {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if out_path.exists() && !opts.overwrite {
                    return Err(BucketError::AlreadyExists(out_path));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut stream = comp.open_stream(format!("/{raw_path}"))?;
                let mut out = BufWriter::new(File::create(&out_path)?);
                std::io::copy(&mut stream, &mut out)?;
            }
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
        let file = BufReader::new(File::open(archive_path)?);
        let mut comp = cfb::CompoundFile::open(file)?;
        let streams: Vec<String> = comp
            .walk()
            .filter(|e| e.is_stream())
            .map(|e| e.path().to_string_lossy().to_string())
            .collect();

        let mut errors = Vec::new();
        for s in &streams {
            match comp.open_stream(s) {
                Ok(mut r) => {
                    if let Err(e) = std::io::copy(&mut r, &mut std::io::sink()) {
                        errors.push(format!("{s}: {e}"));
                    }
                }
                Err(e) => errors.push(format!("{s}: {e}")),
            }
        }
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: streams.len(),
            ok: errors.is_empty(),
            errors,
        })
    }
}
