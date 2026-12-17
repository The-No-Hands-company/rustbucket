use crate::error::{BucketError, Result};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Par2FileStatus {
    pub name: String,
    pub path: PathBuf,
    pub length: u64,
    pub slices_total: usize,
    pub slices_ok: usize,
    pub missing_slices: Vec<usize>,
    pub exists: bool,
    pub full_md5_ok: bool,
}

#[derive(Debug, Clone)]
pub struct Par2Report {
    pub slice_size: u64,
    pub files: Vec<Par2FileStatus>,
    pub recovery_slices_available: usize,
    pub damaged_slices: usize,
    pub all_ok: bool,
    pub repaired_files: usize,
}

#[allow(dead_code)]
struct Par2FileDesc {
    file_id: [u8; 16],
    md5_full: [u8; 16],
    md5_16k: [u8; 16],
    length: u64,
    name: String,
}

struct Par2Ifsc {
    slices: Vec<([u8; 16], u32)>,
}

struct Par2Set {
    base_dir: PathBuf,
    slice_size: u64,
    main_file_ids: Vec<[u8; 16]>,
    file_descs: HashMap<[u8; 16], Par2FileDesc>,
    ifscs: HashMap<[u8; 16], Par2Ifsc>,
    recovery_slices: HashMap<u32, Vec<u8>>,
}

struct Gf16 {
    log: Vec<u16>,
    exp: Vec<u16>,
}

impl Gf16 {
    fn new() -> Self {
        let mut log = vec![0u16; 65536];
        let mut exp = vec![0u16; 65536];
        let mut b: u32 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(65535) {
            log[b as usize] = i as u16;
            *slot = b as u16;
            b <<= 1;
            if b & 0x1_0000 != 0 {
                b ^= 0x1_100B;
            }
        }
        Self { log, exp }
    }

    #[inline]
    fn mul(&self, a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            return 0;
        }
        let sum = self.log[a as usize] as u32 + self.log[b as usize] as u32;
        self.exp[(sum % 65535) as usize]
    }

    #[inline]
    fn div(&self, a: u16, b: u16) -> u16 {
        if a == 0 {
            return 0;
        }
        let diff = (65535 + self.log[a as usize] as u32 - self.log[b as usize] as u32) % 65535;
        self.exp[diff as usize]
    }

    fn pow(&self, a: u16, p: u32) -> u16 {
        if p == 0 {
            return 1;
        }
        if a == 0 {
            return 0;
        }
        let e = ((self.log[a as usize] as u64) * (p as u64)) % 65535;
        self.exp[e as usize]
    }

    fn par2_bases(&self, count: usize) -> Vec<u16> {
        let mut bases = Vec::with_capacity(count);
        let mut k = 1u32;
        while bases.len() < count && k < 65535 {
            if !k.is_multiple_of(3) && !k.is_multiple_of(5) && !k.is_multiple_of(17) && !k.is_multiple_of(257) {
                bases.push(self.exp[k as usize]);
            }
            k += 1;
        }
        bases
    }
}

fn invert_gf16_matrix(gf: &Gf16, mat: &[Vec<u16>]) -> Option<Vec<Vec<u16>>> {
    let n = mat.len();
    let mut a = mat.to_vec();
    let mut inv = vec![vec![0u16; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..n {
        let mut pivot = col;
        while pivot < n && a[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == n {
            return None;
        }
        if pivot != col {
            a.swap(pivot, col);
            inv.swap(pivot, col);
        }
        let diag = a[col][col];
        if diag != 1 {
            for j in 0..n {
                a[col][j] = gf.div(a[col][j], diag);
                inv[col][j] = gf.div(inv[col][j], diag);
            }
        }
        for row in 0..n {
            if row == col || a[row][col] == 0 {
                continue;
            }
            let factor = a[row][col];
            for j in 0..n {
                a[row][j] ^= gf.mul(factor, a[col][j]);
                inv[row][j] ^= gf.mul(factor, inv[col][j]);
            }
        }
    }
    Some(inv)
}

fn par2_slice_mul_add(gf: &Gf16, dst: &mut [u8], src: &[u8], factor: u16) {
    if factor == 0 {
        return;
    }
    for (d, s) in dst.as_chunks_mut::<2>().0.iter_mut().zip(src.as_chunks::<2>().0) {
        let dv = u16::from_le_bytes([d[0], d[1]]);
        let sv = u16::from_le_bytes([s[0], s[1]]);
        let nv = dv ^ gf.mul(sv, factor);
        let out = nv.to_le_bytes();
        d[0] = out[0];
        d[1] = out[1];
    }
}

fn collect_par2_files(par2_path: &Path) -> Result<Vec<PathBuf>> {
    let base_dir = par2_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = par2_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let root_stem = stem.split(".vol").next().unwrap_or(&stem).to_string();

    let mut files = vec![par2_path.to_path_buf()];
    if let Ok(rd) = fs::read_dir(base_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p == par2_path {
                continue;
            }
            if let Some(ext) = p.extension().and_then(|e| e.to_str())
                && ext.eq_ignore_ascii_case("par2")
                && let Some(s) = p.file_stem().and_then(|s| s.to_str())
            {
                let sl = s.to_ascii_lowercase();
                if sl == root_stem || sl.starts_with(&format!("{root_stem}.vol")) {
                    files.push(p);
                }
            }
        }
    }
    Ok(files)
}

fn parse_par2_set(par2_path: &Path) -> Result<Par2Set> {
    let base_dir = par2_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut slice_size = 0u64;
    let mut main_file_ids = Vec::new();
    let mut file_descs = HashMap::new();
    let mut ifscs = HashMap::new();
    let mut recovery_slices = HashMap::new();

    for file_path in collect_par2_files(par2_path)? {
        let data = fs::read(&file_path)?;
        let mut pos = 0usize;
        while pos + 64 <= data.len() {
            if &data[pos..pos + 8] != b"PAR2\0PKT" {
                pos += 1;
                continue;
            }
            let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
            if pkt_len < 64 || pos + pkt_len > data.len() {
                break;
            }
            let pkt_hash = &data[pos + 16..pos + 32];
            let computed = md5::compute(&data[pos + 32..pos + pkt_len]);
            if computed.0 != pkt_hash {
                pos += pkt_len;
                continue;
            }
            let ptype = &data[pos + 48..pos + 64];
            let body = &data[pos + 64..pos + pkt_len];
            if ptype == b"PAR 2.0\0Main\0\0\0\0" && body.len() >= 12 {
                slice_size = u64::from_le_bytes(body[0..8].try_into().unwrap());
                main_file_ids.clear();
                for chunk in body[12..].as_chunks::<16>().0 {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(chunk);
                    main_file_ids.push(id);
                }
            } else if ptype == b"PAR 2.0\0FileDesc" && body.len() >= 56 {
                let mut file_id = [0u8; 16];
                let mut md5_full = [0u8; 16];
                let mut md5_16k = [0u8; 16];
                file_id.copy_from_slice(&body[0..16]);
                md5_full.copy_from_slice(&body[16..32]);
                md5_16k.copy_from_slice(&body[32..48]);
                let length = u64::from_le_bytes(body[48..56].try_into().unwrap());
                let raw_name = &body[56..];
                let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..end]).to_string();
                file_descs.insert(
                    file_id,
                    Par2FileDesc {
                        file_id,
                        md5_full,
                        md5_16k,
                        length,
                        name,
                    },
                );
            } else if ptype == b"PAR 2.0\0IFSC\0\0\0\0" && body.len() >= 16 {
                let mut file_id = [0u8; 16];
                file_id.copy_from_slice(&body[0..16]);
                let mut slices = Vec::new();
                for chunk in body[16..].as_chunks::<20>().0 {
                    let mut smd5 = [0u8; 16];
                    smd5.copy_from_slice(&chunk[0..16]);
                    let crc = u32::from_le_bytes(chunk[16..20].try_into().unwrap());
                    slices.push((smd5, crc));
                }
                ifscs.insert(file_id, Par2Ifsc { slices });
            } else if ptype == b"PAR 2.0\0RecvSlic" && body.len() > 4 {
                let exp = u32::from_le_bytes(body[0..4].try_into().unwrap());
                recovery_slices.insert(exp, body[4..].to_vec());
            }
            pos += pkt_len;
        }
    }

    if slice_size == 0 || file_descs.is_empty() {
        return Err(BucketError::InvalidArchive {
            format: "par2".into(),
            message: "No valid PAR2 Main or FileDesc packets found".into(),
        });
    }

    Ok(Par2Set {
        base_dir,
        slice_size,
        main_file_ids,
        file_descs,
        ifscs,
        recovery_slices,
    })
}

/// Verifies all files referenced by a `.par2` set.
pub fn verify_par2(par2_path: &Path) -> Result<Par2Report> {
    let set = parse_par2_set(par2_path)?;
    let ids: Vec<[u8; 16]> = if set.main_file_ids.is_empty() {
        set.file_descs.keys().copied().collect()
    } else {
        set.main_file_ids.clone()
    };

    let mut files = Vec::new();
    let mut damaged_slices = 0usize;

    for id in ids {
        let Some(desc) = set.file_descs.get(&id) else {
            continue;
        };
        let target = set.base_dir.join(&desc.name);
        let slices_total = desc.length.div_ceil(set.slice_size) as usize;
        let mut missing_slices = Vec::new();
        let mut slices_ok = 0usize;
        let mut exists = false;
        let mut full_md5_ok = false;

        if target.exists() {
            exists = true;
            let bytes = fs::read(&target)?;
            full_md5_ok = bytes.len() as u64 == desc.length
                && md5::compute(&bytes).0 == desc.md5_full;
            if let Some(ifsc) = set.ifscs.get(&id) {
                for s_idx in 0..slices_total {
                    let start = s_idx * (set.slice_size as usize);
                    let end = (start + set.slice_size as usize).min(bytes.len());
                    if start >= bytes.len() {
                        missing_slices.push(s_idx);
                        continue;
                    }
                    let mut padded = vec![0u8; set.slice_size as usize];
                    let take = end - start;
                    padded[..take].copy_from_slice(&bytes[start..end]);
                    // PAR2 IFSC hashes the padded slice (or actual slice length; standard pads to slice_size)
                    let smd5 = md5::compute(&padded).0;
                    let scrc = crc32fast::hash(&padded);
                    if let Some(&(exp_md5, exp_crc)) = ifsc.slices.get(s_idx)
                        && smd5 == exp_md5
                        && scrc == exp_crc
                    {
                        slices_ok += 1;
                    } else {
                        missing_slices.push(s_idx);
                    }
                }
            } else if full_md5_ok {
                slices_ok = slices_total;
            } else {
                missing_slices.extend(0..slices_total);
            }
        } else {
            missing_slices.extend(0..slices_total);
        }

        damaged_slices += missing_slices.len();
        files.push(Par2FileStatus {
            name: desc.name.clone(),
            path: target,
            length: desc.length,
            slices_total,
            slices_ok,
            missing_slices,
            exists,
            full_md5_ok,
        });
    }

    let all_ok = damaged_slices == 0 && files.iter().all(|f| f.full_md5_ok);
    Ok(Par2Report {
        slice_size: set.slice_size,
        files,
        recovery_slices_available: set.recovery_slices.len(),
        damaged_slices,
        all_ok,
        repaired_files: 0,
    })
}

/// Verifies and, if damaged slices are recoverable with available PAR2 recovery slices, repairs the files in place.
pub fn repair_par2(par2_path: &Path) -> Result<Par2Report> {
    let report = verify_par2(par2_path)?;
    if report.all_ok {
        return Ok(report);
    }
    let set = parse_par2_set(par2_path)?;
    if set.recovery_slices.len() < report.damaged_slices {
        return Err(BucketError::Backend {
            format: "par2".into(),
            message: format!(
                "Need {} recovery slices to repair, only {} available",
                report.damaged_slices,
                set.recovery_slices.len()
            ),
        });
    }

    let s_size = set.slice_size as usize;
    let ids: Vec<[u8; 16]> = if set.main_file_ids.is_empty() {
        set.file_descs.keys().copied().collect()
    } else {
        set.main_file_ids.clone()
    };

    // Build global ordered slice list across all files
    let mut all_slices: Vec<(usize, Option<Vec<u8>>)> = Vec::new();
    let mut file_ranges: Vec<(PathBuf, u64, [u8; 16], usize, usize)> = Vec::new();
    for id in &ids {
        let Some(desc) = set.file_descs.get(id) else {
            continue;
        };
        let target = set.base_dir.join(&desc.name);
        let bytes = fs::read(&target).unwrap_or_default();
        let slices_total = desc.length.div_ceil(set.slice_size) as usize;
        let start_global = all_slices.len();
        let ifsc = set.ifscs.get(id);

        for s_idx in 0..slices_total {
            let start = s_idx * s_size;
            let end = (start + s_size).min(bytes.len());
            let mut ok_slice = None;
            if start < bytes.len() {
                let mut padded = vec![0u8; s_size];
                padded[..end - start].copy_from_slice(&bytes[start..end]);
                if let Some(ifsc) = ifsc
                    && let Some(&(exp_md5, exp_crc)) = ifsc.slices.get(s_idx)
                    && md5::compute(&padded).0 == exp_md5
                    && crc32fast::hash(&padded) == exp_crc
                {
                    ok_slice = Some(padded);
                }
            }
            all_slices.push((all_slices.len(), ok_slice));
        }
        file_ranges.push((target, desc.length, desc.md5_full, start_global, slices_total));
    }

    let missing_indices: Vec<usize> = all_slices
        .iter()
        .filter_map(|(idx, data)| if data.is_none() { Some(*idx) } else { None })
        .collect();
    let d = missing_indices.len();
    if d == 0 {
        return verify_par2(par2_path);
    }

    let gf = Gf16::new();
    let bases = gf.par2_bases(all_slices.len());
    let mut rec_used: Vec<(u32, &[u8])> = set
        .recovery_slices
        .iter()
        .map(|(&exp, data)| (exp, data.as_slice()))
        .collect();
    rec_used.sort_by_key(|(exp, _)| *exp);
    rec_used.truncate(d);

    let mut rhs: Vec<Vec<u8>> = rec_used.iter().map(|(_, data)| data.to_vec()).collect();
    for (r_idx, &(exp, _)) in rec_used.iter().enumerate() {
        for (g_idx, opt_slice) in &all_slices {
            if let Some(s_data) = opt_slice {
                let coeff = gf.pow(bases[*g_idx], exp);
                par2_slice_mul_add(&gf, &mut rhs[r_idx], s_data, coeff);
            }
        }
    }

    let mut mat = vec![vec![0u16; d]; d];
    for (r_idx, &(exp, _)) in rec_used.iter().enumerate() {
        for (c_idx, &m_idx) in missing_indices.iter().enumerate() {
            mat[r_idx][c_idx] = gf.pow(bases[m_idx], exp);
        }
    }
    let inv = invert_gf16_matrix(&gf, &mat).ok_or_else(|| BucketError::Backend {
        format: "par2".into(),
        message: "Singular PAR2 recovery matrix".into(),
    })?;

    for (c_idx, &m_idx) in missing_indices.iter().enumerate() {
        let mut recovered = vec![0u8; s_size];
        for (r_idx, r_rhs) in rhs.iter().enumerate() {
            par2_slice_mul_add(&gf, &mut recovered, r_rhs, inv[c_idx][r_idx]);
        }
        all_slices[m_idx].1 = Some(recovered);
    }

    let mut repaired_files = 0usize;
    for (target, length, exp_md5, start_g, count) in file_ranges {
        let mut out_bytes = Vec::with_capacity(length as usize);
        for (_, opt_slice) in all_slices.iter().skip(start_g).take(count) {
            if let Some(slice) = opt_slice {
                let need = (length as usize).saturating_sub(out_bytes.len());
                let take = need.min(slice.len());
                out_bytes.extend_from_slice(&slice[..take]);
            }
        }
        if out_bytes.len() as u64 == length && md5::compute(&out_bytes).0 == exp_md5 {
            let existing = fs::read(&target).unwrap_or_default();
            if existing != out_bytes {
                fs::write(&target, &out_bytes)?;
                repaired_files += 1;
            }
        }
    }

    let mut final_report = verify_par2(par2_path)?;
    final_report.repaired_files = repaired_files;
    Ok(final_report)
}

fn make_par2_packet(set_id: &[u8; 16], ptype: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let pkt_len = 64 + body.len();
    let mut pkt = Vec::with_capacity(pkt_len);
    pkt.extend_from_slice(b"PAR2\0PKT");
    pkt.extend_from_slice(&(pkt_len as u64).to_le_bytes());
    pkt.extend_from_slice(&[0u8; 16]); // placeholder hash
    pkt.extend_from_slice(set_id);
    pkt.extend_from_slice(ptype);
    pkt.extend_from_slice(body);
    let hash = md5::compute(&pkt[32..]);
    pkt[16..32].copy_from_slice(&hash.0);
    pkt
}

/// Creates a `.par2` parity file for `inputs` with `recovery_count` Reed-Solomon recovery slices.
pub fn create_par2(par2_path: &Path, inputs: &[&Path], slice_size: u64, recovery_count: usize) -> Result<()> {
    let s_size = (slice_size.max(64) + 3) & !3; // 4-byte aligned
    let mut file_descs = Vec::new();
    let mut all_slices: Vec<Vec<u8>> = Vec::new();
    let mut ifsc_packets = Vec::new();

    for &inp in inputs {
        let mut raw = Vec::new();
        File::open(inp)?.read_to_end(&mut raw)?;
        let md5_full = md5::compute(&raw).0;
        let md5_16k = md5::compute(&raw[..raw.len().min(16384)]).0;
        let len = raw.len() as u64;
        let name = inp
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let mut fid_input = Vec::new();
        fid_input.extend_from_slice(&md5_16k);
        fid_input.extend_from_slice(&len.to_le_bytes());
        fid_input.extend_from_slice(name.as_bytes());
        let file_id = md5::compute(&fid_input).0;

        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&file_id);
        fd_body.extend_from_slice(&md5_full);
        fd_body.extend_from_slice(&md5_16k);
        fd_body.extend_from_slice(&len.to_le_bytes());
        fd_body.extend_from_slice(name.as_bytes());
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }
        file_descs.push((file_id, fd_body));

        let mut ifsc_body = Vec::from(file_id.as_slice());
        for chunk in raw.chunks(s_size as usize) {
            let mut padded = vec![0u8; s_size as usize];
            padded[..chunk.len()].copy_from_slice(chunk);
            ifsc_body.extend_from_slice(&md5::compute(&padded).0);
            ifsc_body.extend_from_slice(&crc32fast::hash(&padded).to_le_bytes());
            all_slices.push(padded);
        }
        ifsc_packets.push(ifsc_body);
    }

    let mut main_body = Vec::new();
    main_body.extend_from_slice(&s_size.to_le_bytes());
    main_body.extend_from_slice(&(file_descs.len() as u32).to_le_bytes());
    for (fid, _) in &file_descs {
        main_body.extend_from_slice(fid);
    }
    let set_id = md5::compute(&main_body).0;

    let mut out = File::create(par2_path)?;
    out.write_all(&make_par2_packet(&set_id, b"PAR 2.0\0Main\0\0\0\0", &main_body))?;
    for (_, fd_body) in &file_descs {
        out.write_all(&make_par2_packet(&set_id, b"PAR 2.0\0FileDesc", fd_body))?;
    }
    for ifsc_body in &ifsc_packets {
        out.write_all(&make_par2_packet(&set_id, b"PAR 2.0\0IFSC\0\0\0\0", ifsc_body))?;
    }

    let gf = Gf16::new();
    let bases = gf.par2_bases(all_slices.len());
    for exp in 0..recovery_count as u32 {
        let mut rec = vec![0u8; s_size as usize];
        for (i, s) in all_slices.iter().enumerate() {
            let coeff = gf.pow(bases[i], exp);
            par2_slice_mul_add(&gf, &mut rec, s, coeff);
        }
        let mut rec_body = Vec::with_capacity(4 + rec.len());
        rec_body.extend_from_slice(&exp.to_le_bytes());
        rec_body.extend_from_slice(&rec);
        out.write_all(&make_par2_packet(&set_id, b"PAR 2.0\0RecvSlic", &rec_body))?;
    }
    Ok(())
}
