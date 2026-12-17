pub mod ar;
pub mod asar;
pub mod cab;
pub mod cfb;
pub mod chm;
pub mod cpio;
pub mod disk_img;
pub mod dmg;
pub mod ext4;
pub mod fat;
pub mod firmware;
pub mod game_arc;
pub mod iso;
pub mod lha;
pub mod lzip_lzo;
pub mod mail;
pub mod ntfs;
pub mod rar;
pub mod sevenz;
pub mod sfx;
pub mod single_stream;
pub mod squashfs;
pub mod tar_family;
pub mod text_encoding;
pub mod tnef;
pub mod unarc;
pub mod vm_disk;
pub mod wim;
pub mod xar;
pub mod zip;
pub mod zpaq;

use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Collects `(disk_path, archive_relative_path)` pairs for a list of input paths.
pub(crate) fn collect_input_paths(inputs: &[&Path]) -> std::io::Result<Vec<(PathBuf, String)>> {
    let mut items = Vec::new();
    for input in inputs {
        let base_name = input
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "root".to_string());

        if input.is_dir() {
            for entry in WalkDir::new(input) {
                let entry = entry.map_err(std::io::Error::other)?;
                let path = entry.path().to_path_buf();
                let rel = path
                    .strip_prefix(input)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let archive_path = if rel.is_empty() {
                    base_name.clone()
                } else {
                    format!("{base_name}/{rel}")
                };
                items.push((path, archive_path));
            }
        } else {
            items.push((input.to_path_buf(), base_name));
        }
    }
    Ok(items)
}
