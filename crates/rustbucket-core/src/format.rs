use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Canonical identifier for an archive/compression format (e.g. "zip", "tar.zst", "7z").
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FormatId(pub String);

impl FormatId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for FormatId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Capability flags for a format backend.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub read: bool,
    pub write: bool,
    pub list: bool,
    pub test: bool,
    pub multi_file: bool,
}

/// High-level grouping for UI display and backend routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormatFamily {
    Zip,
    Tar,
    SevenZip,
    SingleStream,
    Ar,
    Cpio,
    Cab,
    Iso,
    Lha,
    Rar,
    Zpaq,
    Squashfs,
    Xar,
    Unarc,
    Wim,
    Dmg,
    TextEncoding,
    Fat,
    Ext4,
    Cfb,
    Sfx,
    Ntfs,
    DiskImage,
    Mail,
    VmDisk,
    Tnef,
    Chm,
    Asar,
    GameArchive,
    Firmware,
}

/// Magic byte signature rule for content-based format sniffing.
#[derive(Debug, Clone)]
pub struct MagicRule {
    pub offset: usize,
    pub bytes: &'static [u8],
}

/// Static descriptor for a supported format in the registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormatDescriptor {
    pub id: FormatId,
    pub name: String,
    pub family: FormatFamily,
    /// Primary and alias extensions (lowercase, without leading dot, e.g. "tar.gz", "tgz", "zip").
    pub extensions: Vec<String>,
    pub capabilities: Capabilities,
    pub description: String,
    #[serde(skip)]
    pub magic_rules: Vec<MagicRule>,
}

/// Central registry of all known archive & compression formats.
/// Designed so new formats and container aliases can be registered modularly.
pub struct FormatRegistry {
    descriptors: Vec<FormatDescriptor>,
    by_id: HashMap<String, usize>,
    /// O(1) lowercase extension lookup table (compound & single extensions).
    ext_map: HashMap<String, usize>,
}

impl Default for FormatRegistry {
    fn default() -> Self {
        Self::with_builtin_formats()
    }
}

impl FormatRegistry {
    pub fn new() -> Self {
        Self {
            descriptors: Vec::new(),
            by_id: HashMap::new(),
            ext_map: HashMap::new(),
        }
    }

    /// Registers a format descriptor and indexes its ID and extensions.
    pub fn register(&mut self, mut desc: FormatDescriptor) {
        let idx = self.descriptors.len();
        self.by_id.insert(desc.id.0.clone(), idx);
        let mut seen = std::collections::HashSet::new();
        desc.extensions
            .retain(|ext| seen.insert(ext.to_ascii_lowercase()));
        for ext in &desc.extensions {
            self.ext_map
                .entry(ext.to_ascii_lowercase())
                .or_insert(idx);
        }
        self.descriptors.push(desc);
    }

    pub fn get(&self, id: &str) -> Option<&FormatDescriptor> {
        self.by_id.get(id).map(|&i| &self.descriptors[i])
    }

    pub fn all(&self) -> &[FormatDescriptor] {
        &self.descriptors
    }

    /// Detects format by compound/single file extension (case-insensitive, O(1) lookup).
    pub fn detect_by_extension(&self, path: &Path) -> Option<&FormatDescriptor> {
        let file_name = path.file_name()?.to_str()?.to_ascii_lowercase();
        let pos1 = file_name.rfind('.')?;
        if pos1 > 0
            && let Some(pos2) = file_name[..pos1].rfind('.')
            && pos2 > 0
            && let Some(&idx) = self.ext_map.get(&file_name[pos2 + 1..])
        {
            return Some(&self.descriptors[idx]);
        }
        if pos1 > 0
            && let Some(&idx) = self.ext_map.get(&file_name[pos1 + 1..])
        {
            return Some(&self.descriptors[idx]);
        }
        None
    }

    /// Detects format by inspecting magic bytes at the start of a file.
    pub fn detect_by_magic(&self, path: &Path) -> Option<&FormatDescriptor> {
        let mut file = File::open(path).ok()?;
        let mut buf = [0u8; 512];
        let n = file.read(&mut buf).ok()?;
        let slice = &buf[..n];

        for desc in &self.descriptors {
            for rule in &desc.magic_rules {
                if slice.len() >= rule.offset + rule.bytes.len()
                    && &slice[rule.offset..rule.offset + rule.bytes.len()] == rule.bytes
                {
                    return Some(desc);
                }
            }
        }
        None
    }

    /// Detects format using extension first (preserving compound `.tar.*` distinction),
    /// falling back to magic bytes if the extension is missing or unrecognized.
    pub fn detect(&self, path: &Path) -> Option<&FormatDescriptor> {
        self.detect_by_extension(path)
            .or_else(|| self.detect_by_magic(path))
    }

    /// Populates the registry with all built-in formats.
    pub fn with_builtin_formats() -> Self {
        let mut reg = Self::new();

        let rw_multi = Capabilities {
            read: true,
            write: true,
            list: true,
            test: true,
            multi_file: true,
        };
        let rw_single = Capabilities {
            read: true,
            write: true,
            list: true,
            test: true,
            multi_file: false,
        };
        let ro_multi = Capabilities {
            read: true,
            write: false,
            list: true,
            test: true,
            multi_file: true,
        };

        // 1. ZIP & ZIP-based container formats (Office, OpenDocument, JVM/Android, Packages, Games, CAD/3D, Ebooks)
        reg.register(FormatDescriptor {
            id: FormatId::new("zip"),
            name: "ZIP Archive".into(),
            family: FormatFamily::Zip,
            extensions: vec![
                // Core & comic/ebook
                "zip", "cbz", "fbz", "epub", "ibooks", "maff", "u3p",
                // Java / JVM / Android / Apple
                "jar", "war", "ear", "sar", "har", "par", "kar", "jmod", "apk", "aab", "apks",
                "apkm", "xapk", "aar", "ipa", "tipa",
                // Microsoft Office Open XML & Visio/Project/XPS
                "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlam", "xlsb",
                "pptx", "pptm", "potx", "potm", "ppam", "ppsx", "ppsm", "sldx", "sldm", "vsdx",
                "vsdm", "vstx", "vstm", "vssx", "vssm", "thmx", "xps", "oxps",
                // OpenDocument & LibreOffice/StarOffice
                "odt", "ott", "ods", "ots", "odp", "otp", "odg", "otg", "odf", "odb", "odc",
                "odi", "odm", "oxt", "sxw", "stw", "sxc", "stc", "sxi", "sti", "sxd", "std",
                "sxm",
                // Browser, IDE, Package Managers & Windows AppX/MSIX
                "xpi", "crx", "nex", "vsix", "nupkg", "snupkg", "whl", "egg", "pex", "appx",
                "msix", "appxbundle", "msixbundle", "xap", "air", "bar", "gadget", "plasmoid",
                "kplugin", "sublime-package", "nbm", "lpk", "mpkg", "spk",
                // 3D, CAD, GIS, Design, Diagrams, Music, Education, Mods
                "kmz", "dwfx", "3mf", "amf", "kra", "ora", "sketch", "xd", "sb2", "sb3", "ggb",
                "xmind", "mmap", "xmmap", "bmpr", "mscz", "mxl", "gp", "gpx", "capx", "c3p",
                "scorm", "imscc", "h5p", "slx", "fomod", "omod", "love", "mcpack", "mcworld",
                "mcaddon", "mctemplate", "pk3", "pk4", "pak", "scz", "zxp", "bdoc", "asice",
                "sce", "asics", "scs", "wgt", "sym", "mcz", "osz", "osk", "rpf", "bsz", "wsz",
                "msz", "wal", "ipk", "p3t", "eddx", "edxz", "emmx", "vym", "lyx", "zargo",
                "uml", "xarx", "c4d", "flp", "swz", "mxf", "jnlp", "karaf", "bundle", "dext",
                "eapx", "qtz", "rbz", "skp", "layout", "style", "vdf", "gcf", "ncf",
                "bacpac", "dacpac", "conda", "opk",
                "xzp", "r2z", "dazip", "mepx", "cmproj", "camproj", "prproj", "aepx",
                "kdenlive", "shotcut", "mlt", "ora", "kra", "afdesign", "clip", "sai2", "mdp",
                "csp", "zmap", "vdx", "xoj", "xopp", "rmdoc", "goodnotes", "notability",
                "note", "jnt", "onepkg", "pub", "accdb", "mdb", "ftm", "ftx", "gedcom",
                "gnumeric", "kpr", "ksp", "kpt", "kwd", "kwt", "abw", "zabw", "pages",
                "numbers", "key", "mindnode", "opml", "itms", "ipa", "ipsw", "aar", "kexe",
                "jar", "jad", "cod", "alx", "sis", "sisx", "cabx", "p7z", "z00", "zipx",
                "fcstd", "fzbz", "fzz", "hwpx", "idml", "iwd", "lxf", "mbz", "miz", "mtz",
                "npz", "afpub", "afphoto", "fodp", "fods", "fodt", "pkz", "vgz", "mcz2",
                "abk", "ac5", "ac6", "apz", "ari", "arz", "azip", "b6z", "bcz", "bfz", "bgz",
                "bh", "bkz", "blz", "bmz", "bnz", "boz", "bpz", "bqz", "brz", "btz", "buz",
                "bvz", "bwz", "bxz", "byz", "bzz", "c2z", "cbm", "ccz", "cdz", "cez", "cfz",
                "chz", "ciz", "cjz", "ckz", "clz", "cmz", "cnz", "coz", "cpz", "cqz", "crz",
                "csz", "ctz", "cuz", "cvz", "cwz", "cxz", "cyz", "czip", "dbz", "dcz", "ddz",
                "dfz", "dgz", "dhz", "diz", "djz", "dkz", "dlz", "dmz", "dnz", "doz", "dpz",
                "dqz", "drz", "dsz", "dtz", "duz", "dvz", "dwz", "dxz", "dyz", "dzz", "eaz",
                "ebz", "ecz", "edz", "eez", "efz", "egz", "ehz", "eiz", "ejz", "ekz", "elz",
                "enz", "eoz", "epz", "eqz", "erz", "esz", "etz", "euz", "evz", "ewz", "exz",
                "eyz", "ezz", "faz", "fb2z", "fcz", "fdz", "fez", "ffz", "fgz", "fhz", "fiz",
                "fjz", "fkz", "flz", "fmz", "fnz", "foz", "fpz", "fqz", "frz", "fsz", "ftz",
                "fuz", "fvz", "fwz", "fxz", "fyz",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            capabilities: rw_multi,
            description: "PKZIP archive and compatible ZIP-based container formats".into(),
            magic_rules: vec![
                MagicRule { offset: 0, bytes: b"PK\x03\x04" },
                MagicRule { offset: 0, bytes: b"PK\x05\x06" },
            ],
        });

        // 2. 7-Zip
        reg.register(FormatDescriptor {
            id: FormatId::new("7z"),
            name: "7-Zip Archive".into(),
            family: FormatFamily::SevenZip,
            extensions: vec!["7z".into(), "cb7".into()],
            capabilities: rw_multi,
            description: "7-Zip high-ratio LZMA/LZMA2 archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"7z\xBC\xAF\x27\x1C",
            }],
        });

        // 3. TAR & compressed TAR variants
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.gz"),
            name: "Gzip-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.gz".into(), "tgz".into(), "crate".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Gzip".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.zst"),
            name: "Zstandard-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.zst".into(), "tzst".into(), "tar.zstd".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Zstandard".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.xz"),
            name: "XZ-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.xz".into(), "txz".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with XZ/LZMA2".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.lzma"),
            name: "LZMA-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.lzma".into(), "tlzma".into(), "tlz".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with legacy LZMA".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.bz2"),
            name: "Bzip2-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.bz2".into(), "tbz2".into(), "tb2".into(), "tbz".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Bzip2".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.bz3"),
            name: "Bzip3-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.bz3".into(), "tbz3".into(), "tb3".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Bzip3".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.lz4"),
            name: "LZ4-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.lz4".into(), "tlz4".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with LZ4 frame".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.br"),
            name: "Brotli-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.br".into(), "tbr".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Brotli".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.sz"),
            name: "Snappy-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.sz".into(), "tsz".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with Snappy".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.lz"),
            name: "LZIP-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.lz".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with LZIP".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.lzo"),
            name: "LZOP-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.lzo".into(), "tzo".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with LZO1X".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar.zpaq"),
            name: "ZPAQ-compressed TAR".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar.zpaq".into(), "tzpaq".into()],
            capabilities: rw_multi,
            description: "POSIX TAR archive compressed with ZPAQ context-mixing".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tar"),
            name: "TAR Archive".into(),
            family: FormatFamily::Tar,
            extensions: vec!["tar".into(), "gem".into(), "ova".into(), "cbt".into()],
            capabilities: rw_multi,
            description: "Uncompressed POSIX/USTAR TAR archive and .cbt/.gem/.ova containers".into(),
            magic_rules: vec![MagicRule {
                offset: 257,
                bytes: b"ustar",
            }],
        });

        // 4. Single-file compressed streams
        reg.register(FormatDescriptor {
            id: FormatId::new("gz"),
            name: "Gzip Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec![
                "gz".into(),
                "gzip".into(),
                "svgz".into(),
                "emz".into(),
                "wmz".into(),
                "dia".into(),
                "xcfgz".into(),
                "cgz".into(),
            ],
            capabilities: rw_single,
            description: "Single-file Gzip compressed stream and SVGZ/EMZ/WMZ containers".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x1F\x8B\x08",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("zst"),
            name: "Zstandard Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["zst".into(), "zstd".into()],
            capabilities: rw_single,
            description: "Single-file Zstandard compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x28\xB5\x2F\xFD",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("xz"),
            name: "XZ Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["xz".into()],
            capabilities: rw_single,
            description: "Single-file XZ/LZMA2 compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\xFD7zXZ\x00",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("lzma"),
            name: "LZMA Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["lzma".into()],
            capabilities: rw_single,
            description: "Single-file legacy LZMA compressed stream".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("bz2"),
            name: "Bzip2 Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["bz2".into(), "bzip2".into()],
            capabilities: rw_single,
            description: "Single-file Bzip2 compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"BZh",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("bz3"),
            name: "Bzip3 Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["bz3".into(), "bzip3".into()],
            capabilities: rw_single,
            description: "Single-file Bzip3 compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"BZ3v1",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("lz4"),
            name: "LZ4 Frame Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["lz4".into()],
            capabilities: rw_single,
            description: "Single-file LZ4 frame compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x04\x22\x4D\x18",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("br"),
            name: "Brotli Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["br".into(), "brotli".into()],
            capabilities: rw_single,
            description: "Single-file Brotli compressed stream".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("sz"),
            name: "Snappy Frame Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["sz".into(), "snappy".into()],
            capabilities: rw_single,
            description: "Single-file Snappy frame compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\xFF\x06\x00\x00sNaPpY",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("zlib"),
            name: "Zlib Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["zlib".into(), "zz".into()],
            capabilities: rw_single,
            description: "Single-file RFC 1950 Zlib compressed stream".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("deflate"),
            name: "Raw Deflate Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["deflate".into()],
            capabilities: rw_single,
            description: "Single-file RFC 1951 raw Deflate compressed stream".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("lz"),
            name: "LZIP Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["lz".into(), "lzip".into()],
            capabilities: rw_single,
            description: "Single-file LZIP v1 compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"LZIP\x01",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("lzo"),
            name: "LZO / LZOP Stream".into(),
            family: FormatFamily::SingleStream,
            extensions: vec!["lzo".into(), "lzop".into()],
            capabilities: rw_single,
            description: "Single-file LZO1X / LZOP compressed stream".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x89LZO\x00\r\n\x1A\n",
            }],
        });

        // 5. Unix & package archives (ar/deb, cpio/rpm)
        reg.register(FormatDescriptor {
            id: FormatId::new("ar"),
            name: "Unix ar / Debian Package".into(),
            family: FormatFamily::Ar,
            extensions: vec!["ar".into(), "a".into(), "deb".into(), "udeb".into()],
            capabilities: rw_multi,
            description: "Unix ar archive and Debian .deb/.udeb package container".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"!<arch>\n",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.gz"),
            name: "Gzip-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.gz".into(), "cpgz".into()],
            capabilities: rw_multi,
            description: "Gzip-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.zst"),
            name: "Zstd-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.zst".into()],
            capabilities: rw_multi,
            description: "Zstandard-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.xz"),
            name: "XZ-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.xz".into()],
            capabilities: rw_multi,
            description: "XZ-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.bz2"),
            name: "Bzip2-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.bz2".into()],
            capabilities: rw_multi,
            description: "Bzip2-compressed CPIO archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.bz3"),
            name: "Bzip3-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.bz3".into()],
            capabilities: rw_multi,
            description: "Bzip3-compressed CPIO archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.lz4"),
            name: "LZ4-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.lz4".into()],
            capabilities: rw_multi,
            description: "LZ4-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.lzma"),
            name: "LZMA-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.lzma".into()],
            capabilities: rw_multi,
            description: "LZMA-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.br"),
            name: "Brotli-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.br".into()],
            capabilities: rw_multi,
            description: "Brotli-compressed CPIO archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio.lzo"),
            name: "LZOP-compressed CPIO".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio.lzo".into()],
            capabilities: rw_multi,
            description: "LZOP-compressed CPIO / Linux initramfs archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpio"),
            name: "CPIO Archive".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["cpio".into()],
            capabilities: rw_multi,
            description: "POSIX/SVR4 newc CPIO archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"070701",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("rpm"),
            name: "RPM Package".into(),
            family: FormatFamily::Cpio,
            extensions: vec!["rpm".into()],
            capabilities: ro_multi,
            description: "Red Hat Package Manager archive (CPIO payload)".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\xED\xAB\xEE\xDB",
            }],
        });

        // 6. Windows Cabinet, ISO9660, LHA, RAR, ZPAQ
        reg.register(FormatDescriptor {
            id: FormatId::new("cab"),
            name: "Microsoft Cabinet".into(),
            family: FormatFamily::Cab,
            extensions: vec![
                "cab".into(),
                "msu".into(),
                "diagcab".into(),
                "themepack".into(),
                "deskthemepack".into(),
                "wsp".into(),
                "snp".into(),
                "ppz".into(),
                "xsn".into(),
            ],
            capabilities: rw_multi,
            description: "Microsoft Windows Cabinet (.cab) and MSU/ThemePack containers".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"MSCF",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("iso"),
            name: "ISO-9660 Disc Image".into(),
            family: FormatFamily::Iso,
            extensions: vec!["iso".into()],
            capabilities: ro_multi,
            description: "ISO-9660 optical disc image".into(),
            magic_rules: vec![MagicRule {
                offset: 32769,
                bytes: b"CD001",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cso"),
            name: "Compressed ISO (CSO)".into(),
            family: FormatFamily::Iso,
            extensions: vec!["cso".into()],
            capabilities: ro_multi,
            description: "PSP Zlib-compressed CISO disc image".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"CISO",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("isz"),
            name: "Compressed ISO (ISZ)".into(),
            family: FormatFamily::Iso,
            extensions: vec!["isz".into()],
            capabilities: ro_multi,
            description: "UltraISO Compressed ISO (.isz) disc image".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"IsZ!",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("chd"),
            name: "MAME CHD Disc Image".into(),
            family: FormatFamily::Iso,
            extensions: vec!["chd".into()],
            capabilities: ro_multi,
            description: "MAME Compressed Hunks of Data (.chd) image".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"MComprHD",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("lha"),
            name: "LHA / LZH Archive".into(),
            family: FormatFamily::Lha,
            extensions: vec!["lha".into(), "lzh".into()],
            capabilities: ro_multi,
            description: "LHA / LZH compressed archive".into(),
            magic_rules: vec![MagicRule {
                offset: 2,
                bytes: b"-lh",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("rar"),
            name: "RAR Archive".into(),
            family: FormatFamily::Rar,
            extensions: vec!["rar".into(), "cbr".into(), "r00".into()],
            capabilities: ro_multi,
            description: "RAR4/RAR5 archive, multi-part (.r00), and Comic Book RAR".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"Rar!\x1A\x07",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("zpaq"),
            name: "ZPAQ Archive".into(),
            family: FormatFamily::Zpaq,
            extensions: vec!["zpaq".into()],
            capabilities: rw_single,
            description: "ZPAQ journaling/context-mixing compressed archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"7kSt",
            }],
        });

        // 7. SquashFS & XAR/macOS PKG
        reg.register(FormatDescriptor {
            id: FormatId::new("squashfs"),
            name: "SquashFS Image".into(),
            family: FormatFamily::Squashfs,
            extensions: vec![
                "squashfs".into(),
                "sqfs".into(),
                "sfs".into(),
                "sqsh".into(),
                "snap".into(),
            ],
            capabilities: rw_multi,
            description: "Linux SquashFS compressed filesystem image and Ubuntu Snap".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"hsqs",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("xar"),
            name: "XAR / macOS PKG".into(),
            family: FormatFamily::Xar,
            extensions: vec!["xar".into(), "pkg".into(), "xip".into()],
            capabilities: ro_multi,
            description: "eXtensible ARchive format and macOS .pkg/.xip installers".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"xar!",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("wim"),
            name: "Windows Imaging (WIM / ESD)".into(),
            family: FormatFamily::Wim,
            extensions: vec!["wim".into(), "esd".into(), "swm".into()],
            capabilities: rw_multi,
            description: "Microsoft Windows Imaging (.wim, .esd, .swm) archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"MSWIM\0\0\0",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("dmg"),
            name: "Apple Disk Image (DMG)".into(),
            family: FormatFamily::Dmg,
            extensions: vec!["dmg".into(), "udif".into()],
            capabilities: ro_multi,
            description: "Apple UDIF Disk Image (.dmg)".into(),
            magic_rules: vec![],
        });

        // 7b. Classic Text / Mail Encodings
        reg.register(FormatDescriptor {
            id: FormatId::new("uu"),
            name: "UUencoded File".into(),
            family: FormatFamily::TextEncoding,
            extensions: vec!["uu".into(), "uue".into()],
            capabilities: rw_single,
            description: "Unix-to-Unix (UUencode) ASCII-armored file".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"begin ",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("xxe"),
            name: "XXencoded File".into(),
            family: FormatFamily::TextEncoding,
            extensions: vec!["xxe".into()],
            capabilities: rw_single,
            description: "XXencode ASCII-armored file".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("b64"),
            name: "Base64 Encoded File".into(),
            family: FormatFamily::TextEncoding,
            extensions: vec!["b64".into()],
            capabilities: rw_single,
            description: "RFC 4648 Base64 encoded file".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("yenc"),
            name: "yEnc Encoded File".into(),
            family: FormatFamily::TextEncoding,
            extensions: vec!["yenc".into(), "ync".into()],
            capabilities: rw_single,
            description: "Usenet yEnc binary-to-text encoded file".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"=ybegin ",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("hqx"),
            name: "BinHex 4.0 Encoded File".into(),
            family: FormatFamily::TextEncoding,
            extensions: vec!["hqx".into()],
            capabilities: rw_single,
            description: "Macintosh BinHex 4.0 ASCII-armored file".into(),
            magic_rules: vec![],
        });

        // 7c. Filesystem Images (FAT, EXT2/3/4), OLE2/CFB, Self-Extracting SFX
        reg.register(FormatDescriptor {
            id: FormatId::new("fat"),
            name: "FAT12/16/32 Disk Image".into(),
            family: FormatFamily::Fat,
            extensions: vec!["fat".into(), "vfd".into(), "ima".into()],
            capabilities: ro_multi,
            description: "FAT12/FAT16/FAT32 floppy/disk image".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("ext4"),
            name: "EXT2/EXT3/EXT4 Filesystem".into(),
            family: FormatFamily::Ext4,
            extensions: vec!["ext2".into(), "ext3".into(), "ext4".into()],
            capabilities: ro_multi,
            description: "Linux EXT2/EXT3/EXT4 filesystem image".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("ntfs"),
            name: "NTFS Volume Image".into(),
            family: FormatFamily::Ntfs,
            extensions: vec!["ntfs".into()],
            capabilities: ro_multi,
            description: "Microsoft NTFS filesystem volume image".into(),
            magic_rules: vec![MagicRule {
                offset: 3,
                bytes: b"NTFS    ",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("disk_img"),
            name: "GPT / MBR Disk Image".into(),
            family: FormatFamily::DiskImage,
            extensions: vec!["gpt".into(), "mbr".into(), "raw".into(), "vhd".into()],
            capabilities: ro_multi,
            description: "Partitioned GPT/MBR raw disk image".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("mail"),
            name: "Email / MIME Container".into(),
            family: FormatFamily::Mail,
            extensions: vec!["eml".into(), "mht".into(), "mhtml".into(), "mbox".into()],
            capabilities: ro_multi,
            description: "RFC 5322 Email, MHTML web archive, and MBOX attachment container".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("tnef"),
            name: "Microsoft TNEF (winmail.dat)".into(),
            family: FormatFamily::Tnef,
            extensions: vec!["tnef".into()],
            capabilities: ro_multi,
            description: "Microsoft Outlook TNEF attachment container".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x78\x9F\x3E\x22",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("chm"),
            name: "Compiled HTML Help (CHM)".into(),
            family: FormatFamily::Chm,
            extensions: vec!["chm".into(), "chi".into()],
            capabilities: ro_multi,
            description: "Microsoft Compiled HTML Help (ITSS) archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"ITSF",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("asar"),
            name: "Electron ASAR Archive".into(),
            family: FormatFamily::Asar,
            extensions: vec!["asar".into()],
            capabilities: rw_multi,
            description: "Electron application .asar archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("wad"),
            name: "Doom / Quake WAD Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["wad".into(), "iwad".into(), "pwad".into()],
            capabilities: rw_multi,
            description: "id Tech IWAD/PWAD/WAD2/WAD3 game asset archive".into(),
            magic_rules: vec![
                MagicRule { offset: 0, bytes: b"IWAD" },
                MagicRule { offset: 0, bytes: b"PWAD" },
            ],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("pak_game"),
            name: "Quake PACK Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["pak_quake".into()],
            capabilities: rw_multi,
            description: "Quake / Half-Life PACK game archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"PACK",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("vpk"),
            name: "Valve VPK Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["vpk".into()],
            capabilities: ro_multi,
            description: "Valve Source Engine VPK package".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x34\x12\xAA\x55",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("bsa"),
            name: "Bethesda BSA Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["bsa".into(), "ba2".into()],
            capabilities: ro_multi,
            description: "Bethesda Softworks BSA/BA2 game asset archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"BSA\0",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("grf"),
            name: "Gravity GRF Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["grf".into()],
            capabilities: ro_multi,
            description: "Gravity Ragnarok Online GRF asset archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"Master of Magic",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("mpq"),
            name: "Blizzard MPQ Archive".into(),
            family: FormatFamily::GameArchive,
            extensions: vec!["mpq".into()],
            capabilities: ro_multi,
            description: "Blizzard MoPaQ (.mpq) game asset archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"MPQ\x1A",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("simg"),
            name: "Android Sparse Image".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["simg".into()],
            capabilities: ro_multi,
            description: "Android sparse filesystem image".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x3A\xFF\x26\xED",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("swf"),
            name: "Adobe Flash SWF".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["swf".into()],
            capabilities: ro_multi,
            description: "Adobe Flash SWF (FWS/CWS/ZWS) container".into(),
            magic_rules: vec![
                MagicRule { offset: 0, bytes: b"CWS" },
                MagicRule { offset: 0, bytes: b"ZWS" },
            ],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("shar"),
            name: "Unix Shell Archive (SHAR)".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["shar".into()],
            capabilities: ro_multi,
            description: "Unix self-extracting shell archive (.shar)".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("uimage"),
            name: "U-Boot uImage Firmware".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["uimage".into()],
            capabilities: ro_multi,
            description: "Das U-Boot legacy uImage firmware/kernel container".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x27\x05\x19\x56",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("macbin"),
            name: "MacBinary II/III".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["macbin".into()],
            capabilities: ro_multi,
            description: "Macintosh MacBinary II/III encoded file".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("sit"),
            name: "StuffIt Archive".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["sit".into(), "sitx".into()],
            capabilities: ro_multi,
            description: "Aladdin StuffIt Macintosh archive".into(),
            magic_rules: vec![
                MagicRule {
                    offset: 0,
                    bytes: b"SIT!",
                },
                MagicRule {
                    offset: 0,
                    bytes: b"StuffIt",
                },
            ],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cpt"),
            name: "Compact Pro Archive".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["cpt".into()],
            capabilities: ro_multi,
            description: "Compact Pro classic Macintosh archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("bootimg"),
            name: "Android Boot / Recovery Image".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["bootimg".into(), "boot.img".into(), "recovery.img".into()],
            capabilities: ro_multi,
            description: "Android ANDROID! boot/recovery image unpacker".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"ANDROID!",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("par2"),
            name: "PAR2 Parity Archive".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["par2".into()],
            capabilities: ro_multi,
            description: "PAR2 Reed-Solomon parity & recovery packet set".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"PAR2\0PKT",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("bkf"),
            name: "Microsoft Tape Backup (.bkf)".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["bkf".into()],
            capabilities: ro_multi,
            description: "Windows NTBackup Microsoft Tape Format".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"TAPE",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("dar"),
            name: "Disk Archiver (.dar)".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["dar".into()],
            capabilities: ro_multi,
            description: "DAR Disk Archiver slice".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("fw_carve"),
            name: "Firmware Signature Carver".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["fw".into(), "rom".into()],
            capabilities: ro_multi,
            description: "Binwalk-style firmware carver (SquashFS/Gzip/XZ/Zstd/CPIO/uImage)".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("npy"),
            name: "NumPy Array (.npy)".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["npy".into()],
            capabilities: ro_multi,
            description: "NumPy binary array header & payload".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x93NUMPY",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("fits"),
            name: "FITS Scientific Image".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["fits".into(), "fit".into()],
            capabilities: ro_multi,
            description: "NASA Flexible Image Transport System (FITS)".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"SIMPLE  =",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("hdf5"),
            name: "HDF5 Scientific Container".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["h5".into(), "hdf5".into()],
            capabilities: ro_multi,
            description: "Hierarchical Data Format v5".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x89HDF\r\n\x1a\n",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("parquet"),
            name: "Apache Parquet Columnar".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["parquet".into()],
            capabilities: ro_multi,
            description: "Apache Parquet columnar data container".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"PAR1",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("avro"),
            name: "Apache Avro Container".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["avro".into()],
            capabilities: ro_multi,
            description: "Apache Avro Object Container File".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"Obj\x01",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("rosbag"),
            name: "ROS Bag v2.0".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["bag".into()],
            capabilities: ro_multi,
            description: "Robot Operating System (ROS) bag container".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"#ROSBAG V2.0\n",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("orc"),
            name: "Apache ORC Columnar".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["orc".into()],
            capabilities: ro_multi,
            description: "Apache Optimized Row Columnar (ORC) file".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"ORC",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("veeam"),
            name: "Veeam Backup / Metadata".into(),
            family: FormatFamily::Firmware,
            extensions: vec!["vbm".into(), "vbk".into()],
            capabilities: ro_multi,
            description: "Veeam backup metadata (.vbm) and backup (.vbk) container".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("vhdx"),
            name: "Hyper-V VHDX Virtual Disk".into(),
            family: FormatFamily::VmDisk,
            extensions: vec!["vhdx".into()],
            capabilities: ro_multi,
            description: "Microsoft Hyper-V VHDX virtual hard disk".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"vhdxfile",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("qcow2"),
            name: "QEMU QCOW2 Virtual Disk".into(),
            family: FormatFamily::VmDisk,
            extensions: vec!["qcow2".into(), "qcow".into()],
            capabilities: ro_multi,
            description: "QEMU Copy-On-Write v2/v3 virtual disk image".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"QFI\xFB",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("vdi"),
            name: "VirtualBox VDI Disk".into(),
            family: FormatFamily::VmDisk,
            extensions: vec!["vdi".into()],
            capabilities: ro_multi,
            description: "Oracle VirtualBox Virtual Disk Image (.vdi)".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("vmdk"),
            name: "VMware VMDK Disk".into(),
            family: FormatFamily::VmDisk,
            extensions: vec!["vmdk".into()],
            capabilities: ro_multi,
            description: "VMware Virtual Machine Disk (.vmdk)".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"KDMV",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("multivolume"),
            name: "Split Multi-Volume (.001 / .z01)".into(),
            family: FormatFamily::SevenZip,
            extensions: vec!["001".into(), "z01".into()],
            capabilities: ro_multi,
            description: "Split multi-volume archive first part (.7z.001, .zip.001, .z01, .tar.zst.001)".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("cfb"),
            name: "OLE2 / Compound File (MSI/DOC)".into(),
            family: FormatFamily::Cfb,
            extensions: vec![
                "msi".into(),
                "msp".into(),
                "mst".into(),
                "doc".into(),
                "xls".into(),
                "ppt".into(),
                "msg".into(),
            ],
            capabilities: ro_multi,
            description: "Microsoft OLE2 Compound File Binary (.msi, .doc, .xls, .ppt, .msg)".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("sfx"),
            name: "Self-Extracting Archive (SFX)".into(),
            family: FormatFamily::Sfx,
            extensions: vec!["exe".into(), "sfx".into()],
            capabilities: ro_multi,
            description: "Windows PE executable with embedded ZIP or 7-Zip SFX payload".into(),
            magic_rules: vec![],
        });

        // 8. Retro, Disk Image, and Legacy Archive Formats (via unarc-rs)
        reg.register(FormatDescriptor {
            id: FormatId::new("arj"),
            name: "ARJ Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["arj".into(), "a01".into(), "a02".into()],
            capabilities: ro_multi,
            description: "Archived by Robert Jung (ARJ) archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x60\xEA",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("arc"),
            name: "ARC / PAK Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["arc".into(), "ark".into(), "spk".into()],
            capabilities: ro_multi,
            description: "SEA ARC / NoGate PAK retro archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("ace"),
            name: "ACE Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["ace".into(), "cba".into()],
            capabilities: ro_multi,
            description: "WinACE compressed archive".into(),
            magic_rules: vec![MagicRule {
                offset: 7,
                bytes: b"**ACE**",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("zoo"),
            name: "ZOO Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["zoo".into()],
            capabilities: ro_multi,
            description: "Rahul Dhesi ZOO archive".into(),
            magic_rules: vec![MagicRule {
                offset: 20,
                bytes: b"\xDC\xA7\xC4\xFD",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("ha"),
            name: "HA Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["ha".into()],
            capabilities: ro_multi,
            description: "Harri Hirvola HA archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"HA",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("hyp"),
            name: "HYPER Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["hyp".into()],
            capabilities: ro_multi,
            description: "HYPER compressed archive".into(),
            magic_rules: vec![],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("sqz"),
            name: "SQZ Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["sqz".into()],
            capabilities: ro_multi,
            description: "Squeeze It (SQZ) archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"HLSQZ",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("uc2"),
            name: "UltraCompressor II".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["uc2".into()],
            capabilities: ro_multi,
            description: "UltraCompressor II (UC2) archive".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"UC2\x1A",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("sq"),
            name: "CP/M Squeeze".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["sq".into(), "sq2".into()],
            capabilities: ro_multi,
            description: "CP/M Squeeze (SQ/SQ2) compressed file".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x76\xFF",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("compress_z"),
            name: "Unix Compress (.Z / .tar.Z)".into(),
            family: FormatFamily::Unarc,
            extensions: vec!["z".into(), "tar.z".into(), "taz".into(), "tz".into()],
            capabilities: ro_multi,
            description: "Unix LZW compress (.Z) and compressed TAR (.tar.Z/.taz)".into(),
            magic_rules: vec![MagicRule {
                offset: 0,
                bytes: b"\x1F\x9D",
            }],
        });
        reg.register(FormatDescriptor {
            id: FormatId::new("amiga_retro"),
            name: "Amiga / Retro Disk & Archive".into(),
            family: FormatFamily::Unarc,
            extensions: vec![
                "lzx".into(),
                "dms".into(),
                "adf".into(),
                "hdf".into(),
                "d64".into(),
                "t64".into(),
                "lnx".into(),
                "atr".into(),
                "img".into(),
                "st".into(),
                "ice".into(),
            ],
            capabilities: ro_multi,
            description: "Amiga LZX/DMS/ADF/HDF, C64 D64/T64/Lynx, Atari ATR/ST/ICE, FAT12 IMG".into(),
            magic_rules: vec![],
        });

        reg
    }
}
