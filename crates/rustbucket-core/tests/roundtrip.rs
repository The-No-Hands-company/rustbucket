use rustbucket_core::types::sanitize_entry_path;
use rustbucket_core::{
    CreateOptions, ExtractOptions, RustBucket, compute_file_hashes, join_files, run_benchmark,
    secure_wipe, split_file,
};
use std::fs;
use std::path::Path;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rustbucket_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_path_traversal_rejected() {
    assert!(sanitize_entry_path("../secret.txt").is_err());
    assert!(sanitize_entry_path("a/../../b.txt").is_err());
    assert!(sanitize_entry_path("/etc/passwd").is_err());
    assert!(sanitize_entry_path("normal/sub/file.txt").is_ok());
}

#[test]
fn test_multi_file_roundtrips() {
    let bucket = RustBucket::new();
    let root = temp_dir("multi");
    let src_dir = root.join("src");
    fs::create_dir_all(src_dir.join("nested")).unwrap();
    fs::write(src_dir.join("hello.txt"), b"Hello RustBucket!").unwrap();
    fs::write(src_dir.join("nested/data.bin"), vec![42u8; 4096]).unwrap();

    let extensions = [
        "zip", "tar", "tar.gz", "tar.zst", "tar.xz", "tar.lzma", "tar.bz2", "tar.bz3", "tar.lz4",
        "tar.br", "tar.sz", "tar.lz", "tar.lzo", "tar.zpaq", "7z", "cpio", "cpio.gz", "cpio.zst",
        "cpio.xz", "cpio.bz2", "cpio.bz3", "cpio.lz4", "cpio.lzma", "cpio.br", "cpio.lzo",
        "squashfs", "asar",
    ];

    for ext in extensions {
        let archive_path = root.join(format!("out.{ext}"));
        let extract_dir = root.join(format!("extracted_{ext}"));

        let created = bucket
            .create(&archive_path, &[src_dir.as_path()], &CreateOptions::default())
            .unwrap_or_else(|e| panic!("create failed for {ext}: {e}"));
        assert!(created >= 2, "expected entries for {ext}");

        let entries = bucket
            .list(&archive_path)
            .unwrap_or_else(|e| panic!("list failed for {ext}: {e}"));
        assert!(
            entries.iter().any(|e| e.path.ends_with("hello.txt")),
            "missing hello.txt in {ext}"
        );

        let report = bucket
            .test(&archive_path)
            .unwrap_or_else(|e| panic!("test failed for {ext}: {e}"));
        assert!(report.ok, "integrity test failed for {ext}: {:?}", report.errors);

        bucket
            .extract(&archive_path, &extract_dir, &ExtractOptions::default())
            .unwrap_or_else(|e| panic!("extract failed for {ext}: {e}"));

        let extracted_hello = fs::read(extract_dir.join("src/hello.txt")).unwrap();
        assert_eq!(extracted_hello, b"Hello RustBucket!");
        let extracted_bin = fs::read(extract_dir.join("src/nested/data.bin")).unwrap();
        assert_eq!(extracted_bin, vec![42u8; 4096]);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_single_stream_roundtrips() {
    let bucket = RustBucket::new();
    let root = temp_dir("single");
    let input = root.join("sample.txt");
    let payload = b"Single stream compression roundtrip payload!".repeat(20);
    fs::write(&input, &payload).unwrap();

    for ext in [
        "gz", "zst", "xz", "lzma", "bz2", "bz3", "lz4", "br", "sz", "lz", "lzo", "zpaq", "zlib",
        "deflate", "uu", "xxe", "b64", "yenc", "hqx",
    ] {
        let archive_path = root.join(format!("sample.txt.{ext}"));
        let extract_dir = root.join(format!("out_{ext}"));

        bucket
            .create(&archive_path, &[input.as_path()], &CreateOptions::default())
            .unwrap_or_else(|e| panic!("create failed for {ext}: {e}"));

        let entries = bucket.list(&archive_path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "sample.txt");

        let report = bucket.test(&archive_path).unwrap();
        assert!(report.ok, "test failed for {ext}");

        bucket
            .extract(&archive_path, &extract_dir, &ExtractOptions::default())
            .unwrap();
        let out = fs::read(extract_dir.join("sample.txt")).unwrap();
        assert_eq!(out, payload);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_registry_compound_and_magic_detection() {
    let bucket = RustBucket::new();
    let reg = bucket.registry();

    assert_eq!(
        reg.detect_by_extension(Path::new("foo.tar.gz")).unwrap().id.as_str(),
        "tar.gz"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("foo.tgz")).unwrap().id.as_str(),
        "tar.gz"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("comic.cbz")).unwrap().id.as_str(),
        "zip"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("file.gz")).unwrap().id.as_str(),
        "gz"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("pkg.deb")).unwrap().id.as_str(),
        "ar"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("pkg.rpm")).unwrap().id.as_str(),
        "rpm"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("disc.iso")).unwrap().id.as_str(),
        "iso"
    );
    assert_eq!(
        reg.detect_by_extension(Path::new("comic.cbr")).unwrap().id.as_str(),
        "rar"
    );
    let unique_exts: std::collections::HashSet<&str> = reg
        .all()
        .iter()
        .flat_map(|f| f.extensions.iter().map(String::as_str))
        .collect();
    assert!(
        unique_exts.len() >= 400,
        "expected >= 400 unique extensions, got {}",
        unique_exts.len()
    );
}

#[test]
fn test_ar_and_cab_roundtrips() {
    let bucket = RustBucket::new();
    let root = temp_dir("ar_cab");
    let f1 = root.join("alpha.txt");
    let f2 = root.join("beta.bin");
    fs::write(&f1, b"Alpha content").unwrap();
    fs::write(&f2, vec![7u8; 1024]).unwrap();

    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let exts = ["ar", "cab", "wim"];
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let exts = ["ar", "cab"];
    for ext in exts {
        let archive = root.join(format!("test.{ext}"));
        let out_dir = root.join(format!("out_{ext}"));
        bucket
            .create(&archive, &[f1.as_path(), f2.as_path()], &CreateOptions::default())
            .unwrap_or_else(|e| panic!("create failed for {ext}: {e}"));
        let entries = bucket.list(&archive).unwrap();
        if ext == "wim" {
            assert_eq!(entries.len(), 1);
        } else {
            assert_eq!(entries.len(), 2);
        }
        let report = bucket.test(&archive).unwrap();
        assert!(report.ok, "test failed for {ext}: {:?}", report.errors);
        bucket
            .extract(&archive, &out_dir, &ExtractOptions::default())
            .unwrap();
        assert_eq!(fs::read(out_dir.join("alpha.txt")).unwrap(), b"Alpha content");
        assert_eq!(fs::read(out_dir.join("beta.bin")).unwrap(), vec![7u8; 1024]);
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_encrypted_zip_and_7z_roundtrips() {
    let bucket = RustBucket::new();
    let root = temp_dir("encrypted");
    let src = root.join("secret.txt");
    fs::write(&src, b"Top secret RustBucket payload!").unwrap();

    for ext in ["zip", "7z"] {
        let archive = root.join(format!("enc.{ext}"));
        let out_dir = root.join(format!("out_{ext}"));
        let create_opts = CreateOptions {
            password: Some("hunter2".into()),
            ..Default::default()
        };
        bucket
            .create(&archive, &[src.as_path()], &create_opts)
            .unwrap_or_else(|e| panic!("encrypted create failed for {ext}: {e}"));

        // Wrong or missing password should fail
        assert!(
            bucket
                .extract(&archive, &out_dir, &ExtractOptions::default())
                .is_err(),
            "expected error extracting encrypted {ext} without password"
        );

        let extract_opts = ExtractOptions {
            password: Some("hunter2".into()),
            ..Default::default()
        };
        bucket
            .extract(&archive, &out_dir, &extract_opts)
            .unwrap_or_else(|e| panic!("encrypted extract failed for {ext}: {e}"));
        assert_eq!(
            fs::read(out_dir.join("secret.txt")).unwrap(),
            b"Top secret RustBucket payload!"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_selective_extract_and_convert() {
    let bucket = RustBucket::new();
    let root = temp_dir("select_convert");
    let src_dir = root.join("proj");
    fs::create_dir_all(src_dir.join("keep")).unwrap();
    fs::create_dir_all(src_dir.join("skip")).unwrap();
    fs::write(src_dir.join("keep/a.txt"), b"keep-a").unwrap();
    fs::write(src_dir.join("skip/b.txt"), b"skip-b").unwrap();

    let zip_path = root.join("bundle.zip");
    bucket
        .create(&zip_path, &[src_dir.as_path()], &CreateOptions::default())
        .unwrap();

    // Selective extract only `proj/keep`
    let sel_dir = root.join("sel_out");
    let sel_opts = ExtractOptions {
        only_entries: Some(vec!["proj/keep".into()]),
        ..Default::default()
    };
    bucket.extract(&zip_path, &sel_dir, &sel_opts).unwrap();
    assert!(sel_dir.join("proj/keep/a.txt").exists());
    assert!(!sel_dir.join("proj/skip/b.txt").exists());

    // Convert ZIP -> tar.zst
    let tzst_path = root.join("bundle.tar.zst");
    bucket
        .convert(
            &zip_path,
            &tzst_path,
            &ExtractOptions::default(),
            &CreateOptions::default(),
        )
        .unwrap();

    let conv_dir = root.join("conv_out");
    bucket
        .extract(&tzst_path, &conv_dir, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(conv_dir.join("proj/keep/a.txt")).unwrap(), b"keep-a");
    assert_eq!(fs::read(conv_dir.join("proj/skip/b.txt")).unwrap(), b"skip-b");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_hashing_and_split_join() {
    let root = temp_dir("hash_split");
    let src = root.join("payload.bin");
    let data: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    fs::write(&src, &data).unwrap();

    let h1 = compute_file_hashes(&src).unwrap();
    assert_eq!(h1.size, 10_000);
    assert_eq!(h1.sha256.len(), 64);

    let parts_dir = root.join("parts");
    let parts = split_file(&src, &parts_dir, 3000).unwrap();
    assert_eq!(parts.len(), 4);

    let joined = root.join("joined.bin");
    let total = join_files(&parts[0], &joined).unwrap();
    assert_eq!(total, 10_000);

    let h2 = compute_file_hashes(&joined).unwrap();
    assert_eq!(h1.crc32, h2.crc32);
    assert_eq!(h1.sha256, h2.sha256);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_diff_and_batch_extract() {
    let bucket = RustBucket::new();
    let root = temp_dir("diff_batch");

    let dir_a = root.join("a");
    let dir_b = root.join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(dir_a.join("same.txt"), b"same").unwrap();
    fs::write(dir_a.join("mod.txt"), b"v1").unwrap();
    fs::write(dir_a.join("only_a.txt"), b"a").unwrap();

    fs::write(dir_b.join("same.txt"), b"same").unwrap();
    fs::write(dir_b.join("mod.txt"), b"v2-longer").unwrap();
    fs::write(dir_b.join("only_b.txt"), b"b").unwrap();

    let arc_a = root.join("arc_a.zip");
    let arc_b = root.join("arc_b.zip");
    let a_inputs = [
        dir_a.join("same.txt"),
        dir_a.join("mod.txt"),
        dir_a.join("only_a.txt"),
    ];
    let b_inputs = [
        dir_b.join("same.txt"),
        dir_b.join("mod.txt"),
        dir_b.join("only_b.txt"),
    ];
    let a_refs: Vec<&Path> = a_inputs.iter().map(|p| p.as_path()).collect();
    let b_refs: Vec<&Path> = b_inputs.iter().map(|p| p.as_path()).collect();
    bucket.create(&arc_a, &a_refs, &CreateOptions::default()).unwrap();
    bucket.create(&arc_b, &b_refs, &CreateOptions::default()).unwrap();

    let diff = bucket.diff(&arc_a, &arc_b).unwrap();
    assert_eq!(diff.identical_count, 1);
    assert_eq!(diff.only_in_first, vec!["only_a.txt"]);
    assert_eq!(diff.only_in_second, vec!["only_b.txt"]);
    assert_eq!(diff.modified, vec!["mod.txt"]);

    let batch_dir = root.join("batch");
    let results = bucket
        .batch_extract(
            &[arc_a.as_path(), arc_b.as_path()],
            &batch_dir,
            true,
            &ExtractOptions::default(),
        )
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(batch_dir.join("arc_a/only_a.txt").exists());
    assert!(batch_dir.join("arc_b/only_b.txt").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_benchmark_and_secure_wipe() {
    let rows = run_benchmark(32).unwrap();
    assert_eq!(rows.len(), 9);
    assert!(rows.iter().all(|r| r.compress_mb_s > 0.0 && r.decompress_mb_s > 0.0));

    let root = temp_dir("wipe");
    let target = root.join("secret.dat");
    fs::write(&target, vec![0x55u8; 4096]).unwrap();
    let wiped = secure_wipe(&target, 2).unwrap();
    assert_eq!(wiped, 1);
    assert!(!target.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_multivolume_and_encrypted_list() {
    let bucket = RustBucket::new();
    let root = temp_dir("mv_enc_list");
    let src = root.join("data.txt");
    let payload = b"Multi-volume and encrypted list/test payload!".repeat(50);
    fs::write(&src, &payload).unwrap();

    // Encrypted 7z list_with_password & test_with_password
    let arc_7z = root.join("secret.7z");
    bucket
        .create(
            &arc_7z,
            &[src.as_path()],
            &CreateOptions {
                password: Some("pw123".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let entries = bucket.list_with_password(&arc_7z, Some("pw123")).unwrap();
    assert_eq!(entries.len(), 1);
    let report = bucket.test_with_password(&arc_7z, Some("pw123")).unwrap();
    assert!(report.ok);

    // Split into .7z.001, .7z.002 and open .001 transparently
    let mv_dir = root.join("mv");
    let parts = split_file(&arc_7z, &mv_dir, 64).unwrap();
    assert!(parts.len() >= 2);

    let mv_entries = bucket.list_with_password(&parts[0], Some("pw123")).unwrap();
    assert_eq!(mv_entries.len(), 1);

    let mv_out = root.join("mv_out");
    bucket
        .extract(
            &parts[0],
            &mv_out,
            &ExtractOptions {
                password: Some("pw123".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fs::read(mv_out.join("data.txt")).unwrap(), payload);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_eml_mail_extraction() {
    let bucket = RustBucket::new();
    let root = temp_dir("eml");
    let eml_path = root.join("msg.eml");
    let eml = concat!(
        "From: sender@example.com\r\n",
        "To: user@example.com\r\n",
        "Subject: RustBucket Test\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n\r\n",
        "--BOUNDARY\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "Hello from EML!\r\n",
        "--BOUNDARY\r\n",
        "Content-Type: application/octet-stream; name=\"hello.txt\"\r\n",
        "Content-Disposition: attachment; filename=\"hello.txt\"\r\n\r\n",
        "AttachmentBody",
        "\r\n--BOUNDARY--\r\n"
    );
    fs::write(&eml_path, eml.as_bytes()).unwrap();

    let entries = bucket.list(&eml_path).unwrap();
    assert!(entries.iter().any(|e| e.path == "hello.txt"));

    let out_dir = root.join("out");
    bucket
        .extract(&eml_path, &out_dir, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(out_dir.join("hello.txt")).unwrap(), b"AttachmentBody");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_wad_and_shar_backends() {
    let bucket = RustBucket::new();
    let root = temp_dir("wad_shar");
    let f1 = root.join("lump1.txt");
    fs::write(&f1, b"DOOM-LUMP-DATA").unwrap();

    let wad_path = root.join("test.wad");
    bucket
        .create(&wad_path, &[f1.as_path()], &CreateOptions::default())
        .unwrap();
    let wad_entries = bucket.list(&wad_path).unwrap();
    assert_eq!(wad_entries.len(), 1);
    let wad_out = root.join("wad_out");
    bucket
        .extract(&wad_path, &wad_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(wad_out.join("lump1")).unwrap(), b"DOOM-LUMP-DATA");

    let shar_path = root.join("bundle.shar");
    fs::write(
        &shar_path,
        "#!/bin/sh\ncat << 'EOF' > note.txt\nHello from SHAR\nEOF\n",
    )
    .unwrap();
    let shar_out = root.join("shar_out");
    bucket
        .extract(&shar_path, &shar_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read_to_string(shar_out.join("note.txt")).unwrap(), "Hello from SHAR\n");

    // Test ODC CPIO (070707)
    let odc_path = root.join("test_odc.cpio");
    let content = b"ODC-DATA";
    let fname = b"odc.txt\0";
    let hdr = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0, 1, 0o100644, 0, 0, 1, 0, 0, fname.len(), content.len()
    );
    let trailer_name = b"TRAILER!!!\0";
    let trailer_hdr = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0, 0, 0, 0, 0, 1, 0, 0, trailer_name.len(), 0
    );
    let mut odc_bytes = Vec::new();
    odc_bytes.extend_from_slice(hdr.as_bytes());
    odc_bytes.extend_from_slice(fname);
    odc_bytes.extend_from_slice(content);
    odc_bytes.extend_from_slice(trailer_hdr.as_bytes());
    odc_bytes.extend_from_slice(trailer_name);
    fs::write(&odc_path, &odc_bytes).unwrap();
    let odc_entries = bucket.list(&odc_path).unwrap();
    assert_eq!(odc_entries.len(), 1);
    assert_eq!(odc_entries[0].path, "odc.txt");
    let odc_out = root.join("odc_out");
    bucket
        .extract(&odc_path, &odc_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(odc_out.join("odc.txt")).unwrap(), b"ODC-DATA");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_read_entry_progress_and_macbin() {
    let bucket = RustBucket::new();
    let root = temp_dir("preview_prog");

    let f1 = root.join("readme.txt");
    let f2 = root.join("other.txt");
    fs::write(&f1, b"Preview me!").unwrap();
    fs::write(&f2, b"Other file").unwrap();

    let zip_path = root.join("docs.zip");
    bucket
        .create(&zip_path, &[f1.as_path(), f2.as_path()], &CreateOptions::default())
        .unwrap();

    // Test read_entry
    let preview = bucket.read_entry(&zip_path, "readme.txt", None).unwrap();
    assert_eq!(preview, b"Preview me!");

    // Test progress_tx
    let (tx, rx) = std::sync::mpsc::channel();
    let out_dir = root.join("out");
    bucket
        .extract(
            &zip_path,
            &out_dir,
            &ExtractOptions {
                progress_tx: Some(tx),
                ..Default::default()
            },
        )
        .unwrap();
    let events: Vec<_> = rx.try_iter().collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events.last().unwrap().completed, 2);
    assert_eq!(events.last().unwrap().total, Some(2));

    // Test MacBinary (.macbin)
    let mac_path = root.join("sample.macbin");
    let mut mac = vec![0u8; 128 + 5];
    let fname = b"hello.dat";
    mac[1] = fname.len() as u8;
    mac[2..2 + fname.len()].copy_from_slice(fname);
    mac[83..87].copy_from_slice(&5u32.to_be_bytes());
    mac[128..133].copy_from_slice(b"HELLO");
    fs::write(&mac_path, &mac).unwrap();
    let mac_entries = bucket.list(&mac_path).unwrap();
    assert_eq!(mac_entries[0].path, "hello.dat");
    assert_eq!(bucket.read_entry(&mac_path, "hello.dat", None).unwrap(), b"HELLO");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_readonly_synthetic_fixtures() {
    let root = temp_dir("readonly_fixtures");
    let bucket = RustBucket::new();

    // 1. ISZ
    let isz_path = root.join("disc.isz");
    let mut isz = vec![0u8; 64];
    isz[0..4].copy_from_slice(b"IsZ!");
    isz[12..16].copy_from_slice(&2048u32.to_le_bytes());
    isz[16..20].copy_from_slice(&2u32.to_le_bytes());
    fs::write(&isz_path, &isz).unwrap();
    let isz_entries = bucket.list(&isz_path).unwrap();
    assert_eq!(isz_entries[0].size, 4096);

    // 2. MAME CHD
    let chd_path = root.join("game.chd");
    let mut chd = vec![0u8; 64];
    chd[0..8].copy_from_slice(b"MComprHD");
    chd[12..16].copy_from_slice(&5u32.to_be_bytes());
    chd[32..40].copy_from_slice(&8192u64.to_be_bytes());
    fs::write(&chd_path, &chd).unwrap();
    let chd_entries = bucket.list(&chd_path).unwrap();
    assert_eq!(chd_entries[0].size, 8192);
    assert!(bucket.test(&chd_path).unwrap().ok);

    // 3. Android Sparse Image (.simg) with FILL chunk
    let simg_path = root.join("system.simg");
    let mut simg = vec![0u8; 28 + 16];
    simg[0..4].copy_from_slice(&0xED26_FF3Au32.to_le_bytes());
    simg[8..10].copy_from_slice(&28u16.to_le_bytes());
    simg[10..12].copy_from_slice(&12u16.to_le_bytes());
    simg[12..16].copy_from_slice(&4096u32.to_le_bytes());
    simg[16..20].copy_from_slice(&1u32.to_le_bytes());
    simg[20..24].copy_from_slice(&1u32.to_le_bytes());
    simg[28..30].copy_from_slice(&0xCAC2u16.to_le_bytes());
    simg[32..36].copy_from_slice(&1u32.to_le_bytes());
    simg[36..40].copy_from_slice(&16u32.to_le_bytes());
    simg[40..44].copy_from_slice(b"AAAA");
    fs::write(&simg_path, &simg).unwrap();
    let simg_out = root.join("simg_out");
    bucket
        .extract(&simg_path, &simg_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(simg_out.join("system.img")).unwrap(), vec![b'A'; 4096]);

    // 4. SWF (CWS zlib-compressed)
    let swf_path = root.join("movie.swf");
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, b"TEST").unwrap();
    let zlib_body = enc.finish().unwrap();
    let mut swf = Vec::new();
    swf.extend_from_slice(b"CWS\x0A");
    swf.extend_from_slice(&12u32.to_le_bytes());
    swf.extend_from_slice(&zlib_body);
    fs::write(&swf_path, &swf).unwrap();
    let swf_out = root.join("swf_out");
    bucket
        .extract(&swf_path, &swf_out, &ExtractOptions::default())
        .unwrap();
    let swf_dec = fs::read(swf_out.join("movie_uncompressed.swf")).unwrap();
    assert!(swf_dec.starts_with(b"FWS\x0A") && swf_dec.ends_with(b"TEST"));

    // 5. U-Boot uImage
    let uimg_path = root.join("boot.uimage");
    let mut uimg = vec![0u8; 64];
    uimg[0..4].copy_from_slice(b"\x27\x05\x19\x56");
    uimg[12..16].copy_from_slice(&5u32.to_be_bytes());
    uimg[32..38].copy_from_slice(b"kernel");
    uimg.extend_from_slice(b"HELLO");
    fs::write(&uimg_path, &uimg).unwrap();
    let uimg_out = root.join("uimg_out");
    bucket
        .extract(&uimg_path, &uimg_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(uimg_out.join("kernel.bin")).unwrap(), b"HELLO");

    // 6. QCOW2
    let qcow_path = root.join("disk.qcow2");
    let mut qcow = vec![0u8; 520];
    qcow[0..4].copy_from_slice(b"QFI\xFB");
    qcow[4..8].copy_from_slice(&2u32.to_be_bytes());
    qcow[20..24].copy_from_slice(&12u32.to_be_bytes());
    qcow[24..32].copy_from_slice(&4096u64.to_be_bytes());
    qcow[36..40].copy_from_slice(&1u32.to_be_bytes());
    qcow[40..48].copy_from_slice(&512u64.to_be_bytes());
    fs::write(&qcow_path, &qcow).unwrap();
    let qcow_out = root.join("qcow_out");
    bucket
        .extract(&qcow_path, &qcow_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(qcow_out.join("disk.img")).unwrap().len(), 4096);

    // 7. VDI
    let vdi_path = root.join("disk.vdi");
    let mut vdi = vec![0u8; 516];
    vdi[0x40..0x44].copy_from_slice(b"\x7F\x10\xDA\xBE");
    vdi[0x154..0x158].copy_from_slice(&512u32.to_le_bytes());
    vdi[0x158..0x15C].copy_from_slice(&1024u32.to_le_bytes());
    vdi[0x170..0x178].copy_from_slice(&4096u64.to_le_bytes());
    vdi[0x178..0x17C].copy_from_slice(&4096u32.to_le_bytes());
    vdi[0x180..0x184].copy_from_slice(&1u32.to_le_bytes());
    vdi[512..516].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fs::write(&vdi_path, &vdi).unwrap();
    let vdi_out = root.join("vdi_out");
    bucket
        .extract(&vdi_path, &vdi_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(fs::read(vdi_out.join("disk.img")).unwrap().len(), 4096);

    // 8. Blizzard MPQ
    let mpq_path = root.join("data.mpq");
    let mut mpq = vec![0u8; 32];
    mpq[0..4].copy_from_slice(b"MPQ\x1A");
    mpq[20..24].copy_from_slice(&32u32.to_le_bytes());
    mpq[28..32].copy_from_slice(&2u32.to_le_bytes());
    fs::write(&mpq_path, &mpq).unwrap();
    assert_eq!(bucket.list(&mpq_path).unwrap().len(), 2);

    // 9. Bethesda BSA
    let bsa_path = root.join("mod.bsa");
    let mut bsa = vec![0u8; 36 + 16 + 5 + 16];
    bsa[0..4].copy_from_slice(b"BSA\0");
    bsa[4..8].copy_from_slice(&104u32.to_le_bytes());
    bsa[8..12].copy_from_slice(&36u32.to_le_bytes());
    bsa[16..20].copy_from_slice(&1u32.to_le_bytes());
    bsa[20..24].copy_from_slice(&1u32.to_le_bytes());
    bsa[36 + 8..36 + 12].copy_from_slice(&1u32.to_le_bytes());
    bsa[52] = 4;
    bsa[53..57].copy_from_slice(b"tex\0");
    let data_off = bsa.len() as u32;
    bsa[57 + 8..57 + 12].copy_from_slice(&5u32.to_le_bytes());
    bsa[57 + 12..57 + 16].copy_from_slice(&data_off.to_le_bytes());
    bsa.extend_from_slice(b"HELLO");
    fs::write(&bsa_path, &bsa).unwrap();
    let bsa_entries = bucket.list(&bsa_path).unwrap();
    assert_eq!(bsa_entries.len(), 1);
    assert_eq!(
        bucket.read_entry(&bsa_path, &bsa_entries[0].path, None).unwrap(),
        b"HELLO"
    );

    // 10. Valve VPK v1
    let vpk_path = root.join("pak01_dir.vpk");
    let mut tree = Vec::new();
    tree.extend_from_slice(b"txt\0");
    tree.extend_from_slice(b" \0");
    tree.extend_from_slice(b"hello\0");
    let mut meta = [0u8; 18];
    meta[6..8].copy_from_slice(&0x7FFFu16.to_le_bytes());
    meta[8..12].copy_from_slice(&0u32.to_le_bytes());
    meta[12..16].copy_from_slice(&5u32.to_le_bytes());
    tree.extend_from_slice(&meta);
    tree.extend_from_slice(b"\0\0\0");
    let mut vpk = Vec::new();
    vpk.extend_from_slice(b"\x34\x12\xAA\x55");
    vpk.extend_from_slice(&1u32.to_le_bytes());
    vpk.extend_from_slice(&(tree.len() as u32).to_le_bytes());
    vpk.extend_from_slice(&tree);
    vpk.extend_from_slice(b"HELLO");
    fs::write(&vpk_path, &vpk).unwrap();
    assert_eq!(
        bucket.read_entry(&vpk_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 11. CSO (uncompressed block)
    let cso_path = root.join("disc.cso");
    let mut cso = vec![0u8; 24 + 8 + 2048];
    cso[0..4].copy_from_slice(b"CISO");
    cso[8..16].copy_from_slice(&2048u64.to_le_bytes());
    cso[16..20].copy_from_slice(&2048u32.to_le_bytes());
    cso[20] = 1;
    cso[24..28].copy_from_slice(&(0x8000_0000u32 | 32u32).to_le_bytes());
    cso[28..32].copy_from_slice(&(32u32 + 2048u32).to_le_bytes());
    cso[32..37].copy_from_slice(b"HELLO");
    fs::write(&cso_path, &cso).unwrap();
    let cso_out = root.join("cso_out");
    bucket
        .extract(&cso_path, &cso_out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(&fs::read(cso_out.join("disc.iso")).unwrap()[..5], b"HELLO");

    // 12. StuffIt (.sit)
    let sit_path = root.join("mac.sit");
    let mut sit = vec![0u8; 22 + 112];
    sit[0..4].copy_from_slice(b"SIT!");
    sit[4..6].copy_from_slice(&1u16.to_be_bytes());
    sit[22 + 2] = 9;
    sit[22 + 3..22 + 12].copy_from_slice(b"hello.txt");
    sit[22 + 84..22 + 88].copy_from_slice(&5u32.to_be_bytes());
    sit[22 + 88..22 + 92].copy_from_slice(&5u32.to_be_bytes());
    sit.extend_from_slice(b"HELLO");
    fs::write(&sit_path, &sit).unwrap();
    assert_eq!(
        bucket.read_entry(&sit_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 13. Compact Pro (.cpt)
    let cpt_path = root.join("mac.cpt");
    let data_start = 8u32;
    let dir_off = data_start + 5;
    let mut cpt = vec![0u8; dir_off as usize + 7 + 1 + 9 + 45];
    cpt[0] = 0x01;
    cpt[4..8].copy_from_slice(&dir_off.to_be_bytes());
    cpt[8..13].copy_from_slice(b"HELLO");
    let d = dir_off as usize;
    cpt[d + 4..d + 6].copy_from_slice(&1u16.to_be_bytes());
    cpt[d + 7] = 9;
    cpt[d + 8..d + 17].copy_from_slice(b"hello.txt");
    let meta = d + 17;
    cpt[meta + 21..meta + 25].copy_from_slice(&data_start.to_be_bytes());
    cpt[meta + 33..meta + 37].copy_from_slice(&5u32.to_be_bytes());
    cpt[meta + 41..meta + 45].copy_from_slice(&5u32.to_be_bytes());
    fs::write(&cpt_path, &cpt).unwrap();
    assert_eq!(
        bucket.read_entry(&cpt_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 14. Gravity GRF
    let grf_path = root.join("data.grf");
    let mut tbl = Vec::new();
    tbl.extend_from_slice(b"hello.txt\0");
    let mut grf_meta = [0u8; 17];
    grf_meta[8..12].copy_from_slice(&5u32.to_le_bytes());
    grf_meta[13..17].copy_from_slice(&0u32.to_le_bytes());
    tbl.extend_from_slice(&grf_meta);
    let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut zenc, &tbl).unwrap();
    let ztbl = zenc.finish().unwrap();
    let mut grf = vec![0u8; 46];
    grf[0..15].copy_from_slice(b"Master of Magic");
    grf[30..34].copy_from_slice(&5u32.to_le_bytes());
    grf[38..42].copy_from_slice(&8u32.to_le_bytes());
    grf[42..46].copy_from_slice(&0x200u32.to_le_bytes());
    grf.extend_from_slice(b"HELLO");
    grf.extend_from_slice(&(ztbl.len() as u32).to_le_bytes());
    grf.extend_from_slice(&(tbl.len() as u32).to_le_bytes());
    grf.extend_from_slice(&ztbl);
    fs::write(&grf_path, &grf).unwrap();
    assert_eq!(
        bucket.read_entry(&grf_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 15. Microsoft TNEF (.tnef)
    let tnef_path = root.join("winmail.tnef");
    let mut tnef = vec![0x78, 0x9F, 0x3E, 0x22, 0x01, 0x00];
    let push_tnef_attr = |buf: &mut Vec<u8>, level: u8, id: u32, payload: &[u8]| {
        buf.push(level);
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        let csum: u16 = payload.iter().map(|&b| b as u16).sum();
        buf.extend_from_slice(&csum.to_le_bytes());
    };
    push_tnef_attr(&mut tnef, 0x01, 0x0008_9006, &0x0001_0000u32.to_le_bytes());
    push_tnef_attr(&mut tnef, 0x01, 0x0006_9007, &[0xE4, 0x04, 0, 0, 0, 0, 0, 0]);
    push_tnef_attr(&mut tnef, 0x02, 0x0001_8010, b"hello.txt\0");
    push_tnef_attr(&mut tnef, 0x02, 0x0006_800F, b"HELLO");
    fs::write(&tnef_path, &tnef).unwrap();
    assert_eq!(
        bucket.read_entry(&tnef_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 16. Compiled HTML Help (.chm)
    let chm_path = root.join("help.chm");
    let dir_off = 96usize;
    let chunk_off = dir_off + 84;
    let data_off = chunk_off + 4096;
    let mut chm = vec![0u8; data_off + 5];
    chm[0..4].copy_from_slice(b"ITSF");
    chm[4..8].copy_from_slice(&3u32.to_le_bytes());
    chm[0x40..0x48].copy_from_slice(&(dir_off as u64).to_le_bytes());
    chm[0x58..0x60].copy_from_slice(&(data_off as u64).to_le_bytes());
    chm[dir_off..dir_off + 4].copy_from_slice(b"ITSP");
    chm[dir_off + 8..dir_off + 12].copy_from_slice(&84u32.to_le_bytes());
    chm[dir_off + 16..dir_off + 20].copy_from_slice(&4096u32.to_le_bytes());
    chm[dir_off + 28..dir_off + 32].copy_from_slice(&1u32.to_le_bytes());
    chm[chunk_off..chunk_off + 4].copy_from_slice(b"PMGL");
    let mut p = chunk_off + 20;
    chm[p] = 10;
    p += 1;
    chm[p..p + 10].copy_from_slice(b"/hello.txt");
    p += 10;
    chm[p] = 0; // section 0
    chm[p + 1] = 0; // offset 0
    chm[p + 2] = 5; // length 5
    let free_space = (chunk_off + 4096) - (p + 3);
    chm[chunk_off + 4..chunk_off + 8].copy_from_slice(&(free_space as u32).to_le_bytes());
    chm[data_off..data_off + 5].copy_from_slice(b"HELLO");
    fs::write(&chm_path, &chm).unwrap();
    assert_eq!(
        bucket.read_entry(&chm_path, "hello.txt", None).unwrap(),
        b"HELLO"
    );

    // 17. OLE2 / MSI (.msi) with embedded CAB stream (cfb -> cab chaining)
    let src_cab_file = root.join("app.txt");
    fs::write(&src_cab_file, b"MSI_CAB_OK").unwrap();
    let raw_cab = root.join("inner.cab");
    bucket
        .create(&raw_cab, &[src_cab_file.as_path()], &CreateOptions::default())
        .unwrap();
    let cab_bytes = fs::read(&raw_cab).unwrap();
    assert!(cab_bytes.len() <= 512);
    let msi_path = root.join("installer.msi");
    let mut msi = vec![0u8; 512 * 5]; // header + FAT(0) + Dir(1) + Data(2) + MiniFAT(3)
    msi[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    msi[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor
    msi[26..28].copy_from_slice(&0x0003u16.to_le_bytes()); // major v3
    msi[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // little-endian
    msi[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector shift 512
    msi[32..34].copy_from_slice(&6u16.to_le_bytes()); // mini shift 64
    msi[44..48].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
    msi[48..52].copy_from_slice(&1u32.to_le_bytes()); // first dir sector = 1
    msi[56..60].copy_from_slice(&4096u32.to_le_bytes()); // mini cutoff = 4096
    msi[60..64].copy_from_slice(&3u32.to_le_bytes()); // first miniFAT sector = 3
    msi[64..68].copy_from_slice(&1u32.to_le_bytes()); // 1 miniFAT sector
    msi[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // no DIFAT
    for i in 0..109 {
        let val = if i == 0 { 0u32 } else { 0xFFFF_FFFFu32 };
        msi[76 + i * 4..80 + i * 4].copy_from_slice(&val.to_le_bytes());
    }
    // FAT sector 0 (at offset 512): sect0=FATSECT, sect1..3=ENDOFCHAIN
    let fat = 512;
    msi[fat..fat + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
    msi[fat + 4..fat + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    msi[fat + 8..fat + 12].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    msi[fat + 12..fat + 16].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 4..128 {
        msi[fat + i * 4..fat + i * 4 + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    // Directory sector 1 (at offset 1024): entry 0 = Root Entry, entry 1 = Media.cab
    let dir = 1024;
    let root_utf16: Vec<u16> = "Root Entry\0".encode_utf16().collect();
    for (i, ch) in root_utf16.iter().enumerate() {
        msi[dir + i * 2..dir + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    msi[dir + 64..dir + 66].copy_from_slice(&((root_utf16.len() * 2) as u16).to_le_bytes());
    msi[dir + 66] = 5; // Root Storage
    msi[dir + 67] = 1; // black
    msi[dir + 68..dir + 72].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    msi[dir + 72..dir + 76].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    msi[dir + 76..dir + 80].copy_from_slice(&1u32.to_le_bytes()); // child = 1
    msi[dir + 116..dir + 120].copy_from_slice(&2u32.to_le_bytes()); // mini-stream start = sector 2
    msi[dir + 120..dir + 124].copy_from_slice(&512u32.to_le_bytes()); // mini-stream len = 512

    let e1 = dir + 128;
    let cab_utf16: Vec<u16> = "Media\0".encode_utf16().collect();
    for (i, ch) in cab_utf16.iter().enumerate() {
        msi[e1 + i * 2..e1 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    msi[e1 + 64..e1 + 66].copy_from_slice(&((cab_utf16.len() * 2) as u16).to_le_bytes());
    msi[e1 + 66] = 2; // Stream
    msi[e1 + 67] = 1; // black
    msi[e1 + 68..e1 + 72].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    msi[e1 + 72..e1 + 76].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    msi[e1 + 76..e1 + 80].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    msi[e1 + 116..e1 + 120].copy_from_slice(&0u32.to_le_bytes()); // mini-sector 0
    msi[e1 + 120..e1 + 124].copy_from_slice(&(cab_bytes.len() as u32).to_le_bytes());

    // Data sector 2 (at offset 1536) = mini-stream holding Media.cab
    msi[1536..1536 + cab_bytes.len()].copy_from_slice(&cab_bytes);
    // MiniFAT sector 3 (at offset 2048): 64-byte mini-sectors chained (max 8)
    let mfat = 2048;
    let mini_sectors = cab_bytes.len().div_ceil(64);
    for i in 0..128 {
        let val = if i + 1 < mini_sectors {
            (i + 1) as u32
        } else if i + 1 == mini_sectors {
            0xFFFF_FFFEu32
        } else {
            0xFFFF_FFFFu32
        };
        msi[mfat + i * 4..mfat + i * 4 + 4].copy_from_slice(&val.to_le_bytes());
    }
    fs::write(&msi_path, &msi).unwrap();
    assert_eq!(
        bucket
            .read_entry(&msi_path, "Media.cab/app.txt", None)
            .unwrap(),
        b"MSI_CAB_OK"
    );

    // 18. Android Boot Image (.bootimg)
    let boot_path = root.join("test.bootimg");
    let mut boot = vec![0u8; 2048 * 3];
    boot[0..8].copy_from_slice(b"ANDROID!");
    boot[8..12].copy_from_slice(&5u32.to_le_bytes()); // kernel_sz
    boot[16..20].copy_from_slice(&4u32.to_le_bytes()); // ramdisk_sz
    boot[36..40].copy_from_slice(&2048u32.to_le_bytes()); // page_sz
    boot[2048..2053].copy_from_slice(b"KRNEL");
    boot[4096..4100].copy_from_slice(b"RAMD");
    fs::write(&boot_path, &boot).unwrap();
    assert_eq!(
        bucket.read_entry(&boot_path, "kernel.img", None).unwrap(),
        b"KRNEL"
    );
    assert_eq!(
        bucket
            .read_entry(&boot_path, "ramdisk.cpio.gz", None)
            .unwrap(),
        b"RAMD"
    );

    // 19. PAR2 Parity Archive (.par2)
    let par2_path = root.join("set.par2");
    let mut par2 = vec![0u8; 72];
    par2[0..8].copy_from_slice(b"PAR2\0PKT");
    par2[8..16].copy_from_slice(&72u64.to_le_bytes());
    par2[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");
    par2[64..72].copy_from_slice(b"PAR2BODY");
    fs::write(&par2_path, &par2).unwrap();
    let par2_entries = bucket.list(&par2_path).unwrap();
    assert_eq!(par2_entries.len(), 1);
    assert_eq!(
        bucket
            .read_entry(&par2_path, &par2_entries[0].path, None)
            .unwrap(),
        b"PAR2BODY"
    );

    // 20. Microsoft Tape Format (.bkf) & Disk Archiver (.dar)
    let bkf_path = root.join("backup.bkf");
    let mut bkf = vec![0u8; 64];
    bkf[0..4].copy_from_slice(b"TAPE");
    fs::write(&bkf_path, &bkf).unwrap();
    assert_eq!(bucket.list(&bkf_path).unwrap().len(), 1);

    let dar_path = root.join("slice.dar");
    let mut dar = vec![0u8; 32];
    dar[0..4].copy_from_slice(b"\x00\x00\x00\x7B");
    fs::write(&dar_path, &dar).unwrap();
    assert_eq!(bucket.list(&dar_path).unwrap().len(), 1);

    // 21. Firmware signature carver (.fw)
    let fw_path = root.join("router.fw");
    let mut fw = vec![0xFFu8; 128];
    fw[32..36].copy_from_slice(b"hsqs");
    fw[96..102].copy_from_slice(b"070701");
    fs::write(&fw_path, &fw).unwrap();
    let fw_entries = bucket.list(&fw_path).unwrap();
    assert_eq!(fw_entries.len(), 2);
    assert!(fw_entries[0].path.ends_with(".squashfs"));
    assert!(fw_entries[1].path.ends_with(".cpio"));

    // 22. NumPy (.npy)
    let npy_path = root.join("vec.npy");
    let hdr_str = b"{'descr': '<u1', 'fortran_order': False, 'shape': (4,), }";
    let mut npy = Vec::new();
    npy.extend_from_slice(b"\x93NUMPY\x01\x00");
    npy.extend_from_slice(&(hdr_str.len() as u16).to_le_bytes());
    npy.extend_from_slice(hdr_str);
    npy.extend_from_slice(&[1, 2, 3, 4]);
    fs::write(&npy_path, &npy).unwrap();
    assert_eq!(
        bucket.read_entry(&npy_path, "array.bin", None).unwrap(),
        &[1, 2, 3, 4]
    );

    // 23. FITS (.fits)
    let fits_path = root.join("sky.fits");
    let mut fits = vec![b' '; 2880 + 5];
    fits[0..9].copy_from_slice(b"SIMPLE  =");
    fits[80..84].copy_from_slice(b"END ");
    fits[2880..2885].copy_from_slice(b"PIXEL");
    fs::write(&fits_path, &fits).unwrap();
    assert_eq!(
        bucket.read_entry(&fits_path, "hdu_data.bin", None).unwrap(),
        b"PIXEL"
    );

    // 24. Parquet (.parquet), HDF5 (.h5), Avro (.avro), ROS bag (.bag)
    let pq_path = root.join("table.parquet");
    let mut pq = Vec::new();
    pq.extend_from_slice(b"PAR1");
    pq.extend_from_slice(b"ROWDATA");
    pq.extend_from_slice(b"FOOTER");
    pq.extend_from_slice(&6u32.to_le_bytes());
    pq.extend_from_slice(b"PAR1");
    fs::write(&pq_path, &pq).unwrap();
    assert_eq!(
        bucket
            .read_entry(&pq_path, "footer_thrift.bin", None)
            .unwrap(),
        b"FOOTER"
    );
    assert_eq!(
        bucket
            .read_entry(&pq_path, "row_groups.bin", None)
            .unwrap(),
        b"ROWDATA"
    );

    let h5_path = root.join("data.h5");
    let mut h5 = vec![0u8; 96];
    h5[0..8].copy_from_slice(b"\x89HDF\r\n\x1a\n");
    fs::write(&h5_path, &h5).unwrap();
    assert_eq!(bucket.list(&h5_path).unwrap().len(), 1);

    let avro_path = root.join("events.avro");
    let mut avro = vec![0u8; 24];
    avro[0..4].copy_from_slice(b"Obj\x01");
    fs::write(&avro_path, &avro).unwrap();
    assert_eq!(bucket.list(&avro_path).unwrap().len(), 1);

    let bag_path = root.join("sensor.bag");
    let mut bag = Vec::from(b"#ROSBAG V2.0\n".as_slice());
    bag.extend_from_slice(b"REC1");
    fs::write(&bag_path, &bag).unwrap();
    assert_eq!(
        bucket
            .read_entry(&bag_path, "sensor.bag_records", None)
            .unwrap(),
        b"REC1"
    );

    // 25. Apache ORC (.orc) & Veeam (.vbm)
    let orc_path = root.join("data.orc");
    let mut orc = Vec::from(b"ORCSTRIPE".as_slice());
    orc.extend_from_slice(&[0u8; 4]);
    orc.push(4);
    fs::write(&orc_path, &orc).unwrap();
    assert_eq!(
        bucket
            .read_entry(&orc_path, "data_stripes.bin", None)
            .unwrap(),
        b"STRIPE"
    );

    let vbm_path = root.join("job.vbm");
    fs::write(&vbm_path, b"<BackupMeta Id=\"1\"/>").unwrap();
    assert_eq!(
        bucket.read_entry(&vbm_path, "job.xml", None).unwrap(),
        b"<BackupMeta Id=\"1\"/>"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_par2_verify_and_reed_solomon_repair() {
    let root = temp_dir("par2_repair");
    let data_file = root.join("important.bin");
    let mut original = Vec::with_capacity(300);
    for i in 0..300u32 {
        original.push(((i * 37 + 11) & 0xFF) as u8);
    }
    fs::write(&data_file, &original).unwrap();

    let par2_path = root.join("important.par2");
    rustbucket_core::create_par2(&par2_path, &[data_file.as_path()], 64, 3).unwrap();

    // 1. Clean verify passes
    let rep_ok = rustbucket_core::verify_par2(&par2_path).unwrap();
    assert!(rep_ok.all_ok);
    assert_eq!(rep_ok.damaged_slices, 0);
    assert_eq!(rep_ok.recovery_slices_available, 3);

    // 2. Corrupt two distinct slices (within 3 recovery slices budget)
    let mut corrupted = original.clone();
    corrupted[10] ^= 0xFF;
    corrupted[140] ^= 0xAA;
    fs::write(&data_file, &corrupted).unwrap();

    let rep_bad = rustbucket_core::verify_par2(&par2_path).unwrap();
    assert!(!rep_bad.all_ok);
    assert_eq!(rep_bad.damaged_slices, 2);

    // 3. Reed-Solomon GF(2^16) repair restores exact original file
    let rep_fixed = rustbucket_core::repair_par2(&par2_path).unwrap();
    assert!(rep_fixed.all_ok);
    assert_eq!(rep_fixed.damaged_slices, 0);
    assert_eq!(rep_fixed.repaired_files, 1);
    assert_eq!(fs::read(&data_file).unwrap(), original);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_malformed_and_truncated_archives() {
    let root = temp_dir("malformed");
    let bucket = RustBucket::new();
    let garbage = b"NOT_AN_ARCHIVE_TRUNCATED";

    for ext in [
        "zip", "7z", "tar.gz", "simg", "uimage", "chd", "isz", "cso", "qcow2", "vdi", "vpk",
        "bsa", "grf", "mpq", "chm", "par2", "bootimg", "npy", "fits", "parquet", "orc", "h5",
        "avro", "bag", "bkf", "dar", "sit", "cpt", "macbin", "tnef", "msi",
    ] {
        let p = root.join(format!("bad.{ext}"));
        fs::write(&p, garbage).unwrap();
        assert!(
            bucket.list(&p).is_err(),
            "expected malformed .{ext} to return Err"
        );
        let out = root.join(format!("out_{ext}"));
        assert!(
            bucket.extract(&p, &out, &ExtractOptions::default()).is_err(),
            "expected malformed .{ext} extract to return Err"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
