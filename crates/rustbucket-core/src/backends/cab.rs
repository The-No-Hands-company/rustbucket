use crate::backend::ArchiveBackend;
use crate::backends::collect_input_paths;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use cab::{Cabinet, CabinetBuilder, CompressionType};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::Path;

pub struct CabBackend;

impl ArchiveBackend for CabBackend {
    fn list(&self, archive_path: &Path, _desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let file = BufReader::new(File::open(archive_path)?);
        let cabinet = Cabinet::new(file)?;
        let mut entries = Vec::new();

        for folder in cabinet.folder_entries() {
            for f in folder.file_entries() {
                entries.push(ArchiveEntry {
                    path: f.name().to_string(),
                    kind: EntryKind::File,
                    size: f.uncompressed_size() as u64,
                    compressed_size: None,
                    modified: None,
                    mode: None,
                    crc32: None,
                });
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
        let mut cabinet = Cabinet::new(file)?;
        let names: Vec<String> = cabinet
            .folder_entries()
            .flat_map(|folder| folder.file_entries().map(|f| f.name().to_string()))
            .collect();

        let mut count = 0usize;
        for name in names {
            if !opts.should_extract(&name) {
                continue;
            }
            let rel = sanitize_entry_path(&name)?;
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
            let mut reader = cabinet.read_file(&name)?;
            let mut out = BufWriter::new(File::create(&out_path)?);
            std::io::copy(&mut reader, &mut out)?;
            count += 1;
        }
        Ok(count)
    }

    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        _desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize> {
        let items = collect_input_paths(inputs)?;
        let files: Vec<(std::path::PathBuf, String)> = items
            .into_iter()
            .filter(|(p, _)| !p.is_dir())
            .collect();

        let mut builder = CabinetBuilder::new();
        let compression = if opts.level == 0 {
            CompressionType::None
        } else {
            CompressionType::MsZip
        };
        let folder = builder.add_folder(compression);
        for (_, archive_name) in &files {
            folder.add_file(archive_name);
        }

        let out = BufWriter::new(File::create(archive_path)?);
        let mut cab_writer = builder.build(out)?;
        let mut count = 0usize;
        for (disk_path, _) in &files {
            if let Some(mut entry_writer) = cab_writer.next_file()? {
                let mut src = BufReader::new(File::open(disk_path)?);
                std::io::copy(&mut src, &mut entry_writer)?;
                count += 1;
            }
        }
        cab_writer.finish()?;
        Ok(count)
    }

    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport> {
        let file = BufReader::new(File::open(archive_path)?);
        let mut cabinet = Cabinet::new(file)?;
        let names: Vec<String> = cabinet
            .folder_entries()
            .flat_map(|folder| folder.file_entries().map(|f| f.name().to_string()))
            .collect();

        let mut checked = 0usize;
        let mut errors = Vec::new();
        for name in names {
            checked += 1;
            match cabinet.read_file(&name) {
                Ok(mut r) => {
                    if let Err(e) = std::io::copy(&mut r, &mut std::io::sink()) {
                        errors.push(format!("{name}: {e}"));
                    }
                }
                Err(e) => errors.push(format!("{name}: {e}")),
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
