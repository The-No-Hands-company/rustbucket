use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct VmDiskBackend;

fn disk_image_name(archive_path: &Path) -> String {
    let stem = archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "disk".to_string());
    format!("{stem}.img")
}

fn qcow2_virtual_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 72];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"QFI\xFB" {
        return Err(BucketError::InvalidArchive {
            format: "qcow2".into(),
            message: "Invalid QCOW2 signature".into(),
        });
    }
    Ok(u64::from_be_bytes(hdr[24..32].try_into().unwrap()))
}

fn extract_qcow2(path: &Path, out_path: &Path) -> Result<()> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 72];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"QFI\xFB" {
        return Err(BucketError::InvalidArchive {
            format: "qcow2".into(),
            message: "Invalid QCOW2 signature".into(),
        });
    }
    let cluster_bits = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
    let cluster_size = 1u64 << cluster_bits;
    let virtual_size = u64::from_be_bytes(hdr[24..32].try_into().unwrap());
    let l1_size = u32::from_be_bytes(hdr[36..40].try_into().unwrap()) as usize;
    let l1_offset = u64::from_be_bytes(hdr[40..48].try_into().unwrap());

    f.seek(SeekFrom::Start(l1_offset))?;
    let mut l1_raw = vec![0u8; l1_size * 8];
    f.read_exact(&mut l1_raw)?;

    let entries_per_l2 = (cluster_size / 8) as usize;
    let mut out = BufWriter::new(File::create(out_path)?);
    let zeros = vec![0u8; cluster_size as usize];
    let mut cluster_buf = vec![0u8; cluster_size as usize];
    let mut written = 0u64;

    for l1_chunk in l1_raw.as_chunks::<8>().0 {
        if written >= virtual_size {
            break;
        }
        let l1_val = u64::from_be_bytes(*l1_chunk);
        let l2_offset = l1_val & 0x00FF_FFFF_FFFF_FE00;
        if l2_offset == 0 {
            let skip = (entries_per_l2 as u64) * cluster_size;
            let mut rem = skip.min(virtual_size - written);
            while rem > 0 {
                let n = rem.min(cluster_size) as usize;
                out.write_all(&zeros[..n])?;
                rem -= n as u64;
                written += n as u64;
            }
            continue;
        }
        f.seek(SeekFrom::Start(l2_offset))?;
        let mut l2_raw = vec![0u8; entries_per_l2 * 8];
        f.read_exact(&mut l2_raw)?;
        for l2_chunk in l2_raw.as_chunks::<8>().0 {
            if written >= virtual_size {
                break;
            }
            let to_write = (virtual_size - written).min(cluster_size) as usize;
            let l2_val = u64::from_be_bytes(*l2_chunk);
            let is_compressed = (l2_val >> 62) & 1 != 0;
            if is_compressed {
                let c_bits = 62 - (cluster_bits - 8);
                let host_off = l2_val & ((1u64 << c_bits) - 1);
                let nb_sectors = ((l2_val >> c_bits) & ((1u64 << (62 - c_bits)) - 1)) as usize + 1;
                let max_c_bytes = nb_sectors * 512;
                let mut c_buf = vec![0u8; max_c_bytes];
                f.seek(SeekFrom::Start(host_off))?;
                let n = f.read(&mut c_buf)?;
                let mut dec = flate2::read::DeflateDecoder::new(&c_buf[..n]);
                let mut dec_buf = Vec::with_capacity(to_write);
                let _ = dec.read_to_end(&mut dec_buf);
                dec_buf.resize(to_write, 0);
                out.write_all(&dec_buf[..to_write])?;
            } else {
                let host_off = l2_val & 0x00FF_FFFF_FFFF_FE00;
                if host_off == 0 {
                    out.write_all(&zeros[..to_write])?;
                } else {
                    f.seek(SeekFrom::Start(host_off))?;
                    f.read_exact(&mut cluster_buf[..to_write])?;
                    out.write_all(&cluster_buf[..to_write])?;
                }
            }
            written += to_write as u64;
        }
    }
    out.flush()?;
    Ok(())
}

fn vmdk_virtual_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 512];
    if f.read(&mut hdr)? >= 72 && &hdr[0..4] == b"KDMV" {
        let capacity_sectors = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
        return Ok(capacity_sectors * 512);
    }
    Ok(std::fs::metadata(path)?.len())
}

fn extract_vmdk(path: &Path, out_path: &Path) -> Result<()> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 512];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"KDMV" {
        // Flat or descriptor VMDK fallback
        std::fs::copy(path, out_path)?;
        return Ok(());
    }
    let capacity_sectors = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
    let grain_sectors = u64::from_le_bytes(hdr[20..28].try_into().unwrap()).max(1);
    let num_gtes_per_gt = u32::from_le_bytes(hdr[44..48].try_into().unwrap()) as usize;
    let gd_offset_sectors = u64::from_le_bytes(hdr[56..64].try_into().unwrap());
    let compress_alg = u16::from_le_bytes(hdr[77..79].try_into().unwrap());

    let grain_bytes = (grain_sectors * 512) as usize;
    let total_bytes = capacity_sectors * 512;
    let num_grains = capacity_sectors.div_ceil(grain_sectors);
    let num_gd_entries = ((num_grains as usize) + num_gtes_per_gt - 1) / num_gtes_per_gt.max(1);

    f.seek(SeekFrom::Start(gd_offset_sectors * 512))?;
    let mut gd_raw = vec![0u8; num_gd_entries * 4];
    f.read_exact(&mut gd_raw)?;

    let mut out = BufWriter::new(File::create(out_path)?);
    let zeros = vec![0u8; grain_bytes];
    let mut g_buf = vec![0u8; grain_bytes];
    let mut written = 0u64;

    for gd_chunk in gd_raw.as_chunks::<4>().0 {
        if written >= total_bytes {
            break;
        }
        let gt_sector = u32::from_le_bytes(*gd_chunk) as u64;
        if gt_sector == 0 {
            let skip = (num_gtes_per_gt as u64) * (grain_bytes as u64);
            let mut rem = skip.min(total_bytes - written);
            while rem > 0 {
                let n = rem.min(grain_bytes as u64) as usize;
                out.write_all(&zeros[..n])?;
                rem -= n as u64;
                written += n as u64;
            }
            continue;
        }
        f.seek(SeekFrom::Start(gt_sector * 512))?;
        let mut gt_raw = vec![0u8; num_gtes_per_gt * 4];
        f.read_exact(&mut gt_raw)?;
        for gt_chunk in gt_raw.as_chunks::<4>().0 {
            if written >= total_bytes {
                break;
            }
            let to_write = (total_bytes - written).min(grain_bytes as u64) as usize;
            let grain_sector = u32::from_le_bytes(*gt_chunk) as u64;
            if grain_sector == 0 {
                out.write_all(&zeros[..to_write])?;
            } else {
                f.seek(SeekFrom::Start(grain_sector * 512))?;
                if compress_alg == 1 {
                    let mut m_hdr = [0u8; 12];
                    f.read_exact(&mut m_hdr)?;
                    let c_size = u32::from_le_bytes(m_hdr[8..12].try_into().unwrap()) as usize;
                    let mut c_buf = vec![0u8; c_size];
                    f.read_exact(&mut c_buf)?;
                    let mut dec = flate2::read::ZlibDecoder::new(&c_buf[..]);
                    let mut dec_buf = Vec::with_capacity(to_write);
                    let _ = dec.read_to_end(&mut dec_buf);
                    dec_buf.resize(to_write, 0);
                    out.write_all(&dec_buf[..to_write])?;
                } else {
                    f.read_exact(&mut g_buf[..to_write])?;
                    out.write_all(&g_buf[..to_write])?;
                }
            }
            written += to_write as u64;
        }
    }
    out.flush()?;
    Ok(())
}

fn vdi_virtual_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 512];
    f.read_exact(&mut hdr)?;
    if &hdr[0x40..0x44] != b"\x7F\x10\xDA\xBE" {
        return Err(BucketError::InvalidArchive {
            format: "vdi".into(),
            message: "Invalid VirtualBox VDI signature".into(),
        });
    }
    Ok(u64::from_le_bytes(hdr[0x170..0x178].try_into().unwrap()))
}

fn extract_vdi(path: &Path, out_path: &Path) -> Result<()> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 512];
    f.read_exact(&mut hdr)?;
    if &hdr[0x40..0x44] != b"\x7F\x10\xDA\xBE" {
        return Err(BucketError::InvalidArchive {
            format: "vdi".into(),
            message: "Invalid VirtualBox VDI signature".into(),
        });
    }
    let off_blocks = u32::from_le_bytes(hdr[0x154..0x158].try_into().unwrap()) as u64;
    let off_data = u32::from_le_bytes(hdr[0x158..0x15C].try_into().unwrap()) as u64;
    let disk_size = u64::from_le_bytes(hdr[0x170..0x178].try_into().unwrap());
    let block_size = u32::from_le_bytes(hdr[0x178..0x17C].try_into().unwrap()) as u64;
    let blocks_in_hdd = u32::from_le_bytes(hdr[0x180..0x184].try_into().unwrap()) as usize;

    f.seek(SeekFrom::Start(off_blocks))?;
    let mut map_bytes = vec![0u8; blocks_in_hdd * 4];
    f.read_exact(&mut map_bytes)?;

    let mut out = BufWriter::new(File::create(out_path)?);
    let zeros = vec![0u8; block_size as usize];
    let mut block_buf = vec![0u8; block_size as usize];
    let mut written = 0u64;

    for i in 0..blocks_in_hdd {
        if written >= disk_size {
            break;
        }
        let to_write = ((disk_size - written) as usize).min(block_size as usize);
        let phys = u32::from_le_bytes(map_bytes[i * 4..i * 4 + 4].try_into().unwrap());
        if phys >= 0xFFFF_FFFE {
            out.write_all(&zeros[..to_write])?;
        } else {
            f.seek(SeekFrom::Start(off_data + (phys as u64) * block_size))?;
            f.read_exact(&mut block_buf[..to_write])?;
            out.write_all(&block_buf[..to_write])?;
        }
        written += to_write as u64;
    }
    out.flush()?;
    Ok(())
}

impl ArchiveBackend for VmDiskBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let size = match desc.id.0.as_str() {
            "vhdx" => {
                let mut f = File::open(archive_path)?;
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig)?;
                if &sig != b"vhdxfile" {
                    return Err(BucketError::InvalidArchive {
                        format: "vhdx".into(),
                        message: "Invalid VHDX signature".into(),
                    });
                }
                std::fs::metadata(archive_path)?.len()
            }
            "qcow2" => qcow2_virtual_size(archive_path)?,
            "vdi" => vdi_virtual_size(archive_path)?,
            "vmdk" => vmdk_virtual_size(archive_path)?,
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        };

        Ok(vec![ArchiveEntry {
            path: disk_image_name(archive_path),
            kind: EntryKind::File,
            size,
            compressed_size: Some(std::fs::metadata(archive_path)?.len()),
            modified: None,
            mode: None,
            crc32: None,
        }])
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let name = disk_image_name(archive_path);
        if !opts.should_extract(&name) {
            return Ok(0);
        }
        let rel = sanitize_entry_path(&name)?;
        let out_path = dest_dir.join(rel);
        if out_path.exists() && !opts.overwrite {
            return Err(BucketError::AlreadyExists(out_path));
        }

        match desc.id.0.as_str() {
            "vhdx" => {
                let mut f = File::open(archive_path)?;
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig)?;
                if &sig != b"vhdxfile" {
                    return Err(BucketError::InvalidArchive {
                        format: "vhdx".into(),
                        message: "Invalid VHDX signature".into(),
                    });
                }
                let mut v = vhdx::Vhdx::load(archive_path);
                let mut reader = v.reader();
                let mut out = BufWriter::new(File::create(&out_path)?);
                std::io::copy(&mut reader, &mut out)?;
            }
            "qcow2" => extract_qcow2(archive_path, &out_path)?,
            "vdi" => extract_vdi(archive_path, &out_path)?,
            "vmdk" => extract_vmdk(archive_path, &out_path)?,
            other => return Err(BucketError::UnknownFormatId(other.to_string())),
        }
        Ok(1)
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
        let entries = self.list(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: entries.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
