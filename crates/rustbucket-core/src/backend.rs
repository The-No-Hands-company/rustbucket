use crate::error::{BucketError, Result};
use crate::format::{FormatDescriptor, FormatFamily, FormatRegistry};
use crate::types::{
    ArchiveDiff, ArchiveEntry, ArchiveInfo, CreateOptions, EntryKind, ExtractOptions, TestReport,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Trait implemented by every archive/compression backend in RustBucket.
pub trait ArchiveBackend: Send + Sync {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>>;
    fn list_with_password(
        &self,
        archive_path: &Path,
        desc: &FormatDescriptor,
        _password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        self.list(archive_path, desc)
    }
    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize>;
    fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        desc: &FormatDescriptor,
        opts: &CreateOptions,
    ) -> Result<usize>;
    fn test(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<TestReport>;
    fn test_with_password(
        &self,
        archive_path: &Path,
        desc: &FormatDescriptor,
        _password: Option<&str>,
    ) -> Result<TestReport> {
        self.test(archive_path, desc)
    }
}

/// High-level entry point for inspecting, extracting, creating, and testing archives.
pub struct RustBucket {
    registry: FormatRegistry,
}

impl Default for RustBucket {
    fn default() -> Self {
        Self::new()
    }
}

impl RustBucket {
    pub fn new() -> Self {
        Self {
            registry: FormatRegistry::with_builtin_formats(),
        }
    }

    pub fn registry(&self) -> &FormatRegistry {
        &self.registry
    }

    pub fn detect_format(&self, path: &Path) -> Result<&FormatDescriptor> {
        self.registry
            .detect(path)
            .ok_or_else(|| BucketError::UnsupportedFormat(path.to_path_buf()))
    }

    fn backend_for(&self, family: FormatFamily) -> &'static dyn ArchiveBackend {
        match family {
            FormatFamily::Zip => &crate::backends::zip::ZipBackend,
            FormatFamily::Tar => &crate::backends::tar_family::TarBackend,
            FormatFamily::SevenZip => &crate::backends::sevenz::SevenZipBackend,
            FormatFamily::SingleStream => &crate::backends::single_stream::SingleStreamBackend,
            FormatFamily::Ar => &crate::backends::ar::ArBackend,
            FormatFamily::Cpio => &crate::backends::cpio::CpioBackend,
            FormatFamily::Cab => &crate::backends::cab::CabBackend,
            FormatFamily::Iso => &crate::backends::iso::IsoBackend,
            FormatFamily::Lha => &crate::backends::lha::LhaBackend,
            FormatFamily::Rar => &crate::backends::rar::RarBackend,
            FormatFamily::Zpaq => &crate::backends::zpaq::ZpaqBackend,
            FormatFamily::Squashfs => &crate::backends::squashfs::SquashfsBackend,
            FormatFamily::Xar => &crate::backends::xar::XarBackend,
            FormatFamily::Unarc => &crate::backends::unarc::UnarcBackend,
            FormatFamily::Wim => &crate::backends::wim::WimBackend,
            FormatFamily::Dmg => &crate::backends::dmg::DmgBackend,
            FormatFamily::TextEncoding => &crate::backends::text_encoding::TextEncodingBackend,
            FormatFamily::Fat => &crate::backends::fat::FatBackend,
            FormatFamily::Ext4 => &crate::backends::ext4::Ext4Backend,
            FormatFamily::Cfb => &crate::backends::cfb::CfbBackend,
            FormatFamily::Sfx => &crate::backends::sfx::SfxBackend,
            FormatFamily::Ntfs => &crate::backends::ntfs::NtfsBackend,
            FormatFamily::DiskImage => &crate::backends::disk_img::DiskImageBackend,
            FormatFamily::Mail => &crate::backends::mail::MailBackend,
            FormatFamily::VmDisk => &crate::backends::vm_disk::VmDiskBackend,
            FormatFamily::Tnef => &crate::backends::tnef::TnefBackend,
            FormatFamily::Chm => &crate::backends::chm::ChmBackend,
            FormatFamily::Asar => &crate::backends::asar::AsarBackend,
            FormatFamily::GameArchive => &crate::backends::game_arc::GameArchiveBackend,
            FormatFamily::Firmware => &crate::backends::firmware::FirmwareBackend,
        }
    }

    /// If `archive_path` is a `.001` or `.z01` multi-volume split archive, joins all parts into a temp file
    /// with the underlying extension (e.g. `foo.7z.001` -> `temp/foo.7z`, `foo.z01` -> `temp/foo.zip`) and returns `(temp_dir, joined_path)`.
    fn materialize_multivolume(&self, archive_path: &Path) -> Result<Option<(PathBuf, PathBuf)>> {
        let name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        if let Some(inner_name) = name.strip_suffix(".001") {
            let dir = std::env::temp_dir().join(format!(
                "rustbucket_mv_{}_{}",
                std::process::id(),
                nonce
            ));
            std::fs::create_dir_all(&dir)?;
            let joined = dir.join(inner_name);
            crate::tools::join_files(archive_path, &joined)?;
            return Ok(Some((dir, joined)));
        }

        if let Some(stem) = name.strip_suffix(".z01").or_else(|| name.strip_suffix(".Z01")) {
            let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
            let dir = std::env::temp_dir().join(format!(
                "rustbucket_mvz_{}_{}",
                std::process::id(),
                nonce
            ));
            std::fs::create_dir_all(&dir)?;
            let joined = dir.join(format!("{stem}.zip"));
            let mut out = std::io::BufWriter::new(std::fs::File::create(&joined)?);
            let mut idx = 1usize;
            loop {
                let part = parent.join(format!("{stem}.z{idx:02}"));
                if !part.exists() {
                    break;
                }
                let mut r = std::io::BufReader::new(std::fs::File::open(&part)?);
                std::io::copy(&mut r, &mut out)?;
                idx += 1;
            }
            let last_zip = parent.join(format!("{stem}.zip"));
            if last_zip.exists() {
                let mut r = std::io::BufReader::new(std::fs::File::open(&last_zip)?);
                std::io::copy(&mut r, &mut out)?;
            }
            std::io::Write::flush(&mut out)?;
            return Ok(Some((dir, joined)));
        }

        Ok(None)
    }

    pub fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntry>> {
        self.list_with_password(archive_path, None)
    }

    pub fn list_with_password(
        &self,
        archive_path: &Path,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        if let Some((dir, joined)) = self.materialize_multivolume(archive_path)? {
            let res = self.list_with_password(&joined, password);
            let _ = std::fs::remove_dir_all(&dir);
            return res;
        }
        let desc = self.detect_format(archive_path)?;
        if !desc.capabilities.list {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "list",
            });
        }
        self.backend_for(desc.family)
            .list_with_password(archive_path, desc, password)
    }

    pub fn info(&self, archive_path: &Path) -> Result<ArchiveInfo> {
        self.info_with_password(archive_path, None)
    }

    pub fn info_with_password(
        &self,
        archive_path: &Path,
        password: Option<&str>,
    ) -> Result<ArchiveInfo> {
        if let Some((dir, joined)) = self.materialize_multivolume(archive_path)? {
            let res = self.info_with_password(&joined, password);
            let _ = std::fs::remove_dir_all(&dir);
            return res;
        }
        let desc = self.detect_format(archive_path)?;
        let entries = self.list_with_password(archive_path, password)?;
        let archive_file_size = std::fs::metadata(archive_path)?.len();
        let file_count = entries
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .count();
        let dir_count = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Directory)
            .count();
        let total_uncompressed_size = entries.iter().map(|e| e.size).sum();

        Ok(ArchiveInfo {
            format_id: desc.id.0.clone(),
            format_name: desc.name.clone(),
            entry_count: entries.len(),
            file_count,
            dir_count,
            total_uncompressed_size,
            archive_file_size,
        })
    }

    pub fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        if let Some((dir, joined)) = self.materialize_multivolume(archive_path)? {
            let res = self.extract(&joined, dest_dir, opts);
            let _ = std::fs::remove_dir_all(&dir);
            return res;
        }
        let desc = self.detect_format(archive_path)?;
        if !desc.capabilities.read {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "extract",
            });
        }
        std::fs::create_dir_all(dest_dir)?;
        self.backend_for(desc.family)
            .extract(archive_path, dest_dir, desc, opts)
    }

    pub fn create(
        &self,
        archive_path: &Path,
        inputs: &[&Path],
        opts: &CreateOptions,
    ) -> Result<usize> {
        let desc = match &opts.format_override {
            Some(id) => self
                .registry
                .get(id)
                .ok_or_else(|| BucketError::UnknownFormatId(id.clone()))?,
            None => self
                .registry
                .detect_by_extension(archive_path)
                .ok_or_else(|| BucketError::UnsupportedFormat(archive_path.to_path_buf()))?,
        };
        if !desc.capabilities.write {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "create",
            });
        }
        if let Some(parent) = archive_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        self.backend_for(desc.family)
            .create(archive_path, inputs, desc, opts)
    }

    pub fn test(&self, archive_path: &Path) -> Result<TestReport> {
        self.test_with_password(archive_path, None)
    }

    pub fn test_with_password(
        &self,
        archive_path: &Path,
        password: Option<&str>,
    ) -> Result<TestReport> {
        if let Some((dir, joined)) = self.materialize_multivolume(archive_path)? {
            let res = self.test_with_password(&joined, password);
            let _ = std::fs::remove_dir_all(&dir);
            return res;
        }
        let desc = self.detect_format(archive_path)?;
        if !desc.capabilities.test {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "test",
            });
        }
        self.backend_for(desc.family)
            .test_with_password(archive_path, desc, password)
    }

    /// Converts any readable archive into any writable archive format.
    pub fn convert(
        &self,
        src_archive: &Path,
        dst_archive: &Path,
        extract_opts: &ExtractOptions,
        create_opts: &CreateOptions,
    ) -> Result<usize> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!(
            "rustbucket_convert_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&staging)?;

        let result = (|| {
            self.extract(src_archive, &staging, extract_opts)?;
            let mut top_inputs = Vec::new();
            for entry in std::fs::read_dir(&staging)? {
                top_inputs.push(entry?.path());
            }
            let refs: Vec<&Path> = top_inputs.iter().map(|p| p.as_path()).collect();
            self.create(dst_archive, &refs, create_opts)
        })();

        let _ = std::fs::remove_dir_all(&staging);
        result
    }

    /// Compares two archives by entry path, kind, size, and CRC32.
    pub fn diff(&self, first: &Path, second: &Path) -> Result<ArchiveDiff> {
        let a = self.list(first)?;
        let b = self.list(second)?;

        let map_a: HashMap<String, &ArchiveEntry> =
            a.iter().map(|e| (e.path.replace('\\', "/"), e)).collect();
        let map_b: HashMap<String, &ArchiveEntry> =
            b.iter().map(|e| (e.path.replace('\\', "/"), e)).collect();

        let mut only_in_first = Vec::new();
        let mut only_in_second = Vec::new();
        let mut modified = Vec::new();
        let mut identical_count = 0usize;

        for (path, ea) in &map_a {
            match map_b.get(path) {
                None => only_in_first.push(path.clone()),
                Some(eb) => {
                    let same_crc = match (ea.crc32, eb.crc32) {
                        (Some(ca), Some(cb)) => ca == cb,
                        _ => true,
                    };
                    if ea.kind == eb.kind && ea.size == eb.size && same_crc {
                        identical_count += 1;
                    } else {
                        modified.push(path.clone());
                    }
                }
            }
        }
        for path in map_b.keys() {
            if !map_a.contains_key(path) {
                only_in_second.push(path.clone());
            }
        }

        only_in_first.sort();
        only_in_second.sort();
        modified.sort();

        Ok(ArchiveDiff {
            only_in_first,
            only_in_second,
            modified,
            identical_count,
        })
    }

    /// Extracts multiple archives into `dest_dir`, optionally placing each in a subfolder named after its stem.
    pub fn batch_extract(
        &self,
        archives: &[&Path],
        dest_dir: &Path,
        into_subfolders: bool,
        opts: &ExtractOptions,
    ) -> Result<Vec<(PathBuf, usize)>> {
        let mut results = Vec::with_capacity(archives.len());
        for &archive in archives {
            let target = if into_subfolders {
                let stem = archive
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "extracted".to_string());
                dest_dir.join(stem)
            } else {
                dest_dir.to_path_buf()
            };
            let count = self.extract(archive, &target, opts)?;
            results.push((target, count));
        }
        Ok(results)
    }

    /// Extracts a single entry from `archive_path` and returns its raw bytes (useful for previews).
    pub fn read_entry(
        &self,
        archive_path: &Path,
        entry_path: &str,
        password: Option<&str>,
    ) -> Result<Vec<u8>> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!(
            "rustbucket_preview_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&staging)?;

        let opts = ExtractOptions {
            overwrite: true,
            preserve_permissions: false,
            password: password.map(String::from),
            only_entries: Some(vec![entry_path.to_string()]),
            progress_tx: None,
        };
        let res = (|| -> Result<Vec<u8>> {
            self.extract(archive_path, &staging, &opts)?;
            let rel = crate::types::sanitize_entry_path(entry_path)?;
            let target = staging.join(rel);
            Ok(std::fs::read(target)?)
        })();
        let _ = std::fs::remove_dir_all(&staging);
        res
    }

    /// Adds files/directories to an existing writable multi-file archive by staging & repacking.
    pub fn add_to_archive(
        &self,
        archive_path: &Path,
        new_inputs: &[&Path],
        opts: &CreateOptions,
    ) -> Result<usize> {
        let desc = self.detect_format(archive_path)?;
        if !desc.capabilities.write || !desc.capabilities.read || !desc.capabilities.multi_file {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "add_to_archive",
            });
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!(
            "rustbucket_edit_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&staging)?;
        let res = (|| -> Result<usize> {
            let ex_opts = ExtractOptions {
                overwrite: true,
                password: opts.password.clone(),
                ..Default::default()
            };
            self.extract(archive_path, &staging, &ex_opts)?;
            for &inp in new_inputs {
                let name = inp
                    .file_name()
                    .ok_or_else(|| {
                        BucketError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("Invalid input path: {}", inp.display()),
                        ))
                    })?;
                let dst = staging.join(name);
                if inp.is_dir() {
                    for entry in walkdir::WalkDir::new(inp).into_iter().filter_map(|e| e.ok()) {
                        let rel = entry.path().strip_prefix(inp).unwrap_or(entry.path());
                        let target = dst.join(rel);
                        if entry.file_type().is_dir() {
                            std::fs::create_dir_all(&target)?;
                        } else {
                            if let Some(p) = target.parent() {
                                std::fs::create_dir_all(p)?;
                            }
                            std::fs::copy(entry.path(), &target)?;
                        }
                    }
                } else {
                    std::fs::copy(inp, &dst)?;
                }
            }
            let top_items: Vec<std::path::PathBuf> = std::fs::read_dir(&staging)?
                .filter_map(|e| e.ok().map(|de| de.path()))
                .collect();
            let refs: Vec<&Path> = top_items.iter().map(|p| p.as_path()).collect();
            let tmp_out = staging.join("__repacked__.tmp");
            let backend = self.backend_for(desc.family);
            let count = backend.create(&tmp_out, &refs, desc, opts)?;
            std::fs::copy(&tmp_out, archive_path)?;
            Ok(count)
        })();
        let _ = std::fs::remove_dir_all(&staging);
        res
    }

    /// Deletes entries from an existing writable multi-file archive by staging & repacking.
    pub fn delete_from_archive(
        &self,
        archive_path: &Path,
        delete_paths: &[String],
        opts: &CreateOptions,
    ) -> Result<usize> {
        let desc = self.detect_format(archive_path)?;
        if !desc.capabilities.write || !desc.capabilities.read || !desc.capabilities.multi_file {
            return Err(BucketError::UnsupportedOperation {
                format: desc.id.0.clone(),
                operation: "delete_from_archive",
            });
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = std::env::temp_dir().join(format!(
            "rustbucket_del_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&staging)?;
        let res = (|| -> Result<usize> {
            let ex_opts = ExtractOptions {
                overwrite: true,
                password: opts.password.clone(),
                ..Default::default()
            };
            self.extract(archive_path, &staging, &ex_opts)?;
            for del in delete_paths {
                let rel = crate::types::sanitize_entry_path(del)?;
                let target = staging.join(rel);
                if target.is_dir() {
                    let _ = std::fs::remove_dir_all(&target);
                } else if target.exists() {
                    let _ = std::fs::remove_file(&target);
                }
            }
            let top_items: Vec<std::path::PathBuf> = std::fs::read_dir(&staging)?
                .filter_map(|e| e.ok().map(|de| de.path()))
                .collect();
            let refs: Vec<&Path> = top_items.iter().map(|p| p.as_path()).collect();
            let tmp_out = staging.join("__repacked__.tmp");
            let backend = self.backend_for(desc.family);
            let count = backend.create(&tmp_out, &refs, desc, opts)?;
            std::fs::copy(&tmp_out, archive_path)?;
            Ok(count)
        })();
        let _ = std::fs::remove_dir_all(&staging);
        res
    }
}
