# RustBucket

An alternative, extensible archive manager written in Rust — supporting **109 format handlers and 602 file extensions** with a unified core library, fast CLI (`rb`), and native GUI (`rustbucket-gui`).

## Workspace Structure

- `crates/rustbucket-core` — Core traits, extensible `FormatRegistry` (magic-byte + compound-extension detection), 18 format-family backends, AES-256 encryption (including password-protected listing/testing), multi-volume `.001` support, conversion, diffing, hashing, split/join, benchmark, and secure wipe.
- `crates/rustbucket-cli` — Command-line interface (`rb`) for all archive, filesystem, mail, and file utility operations.
- `crates/rustbucket-gui` — Native desktop GUI built with `eframe` / `egui` featuring drag-and-drop, folder-tree navigation, selective extraction, sortable columns, conversion, checksums, archive comparison, split/join, batch extract, and codec benchmarking.

## Supported Formats (109 handlers, 602 extensions)

- **ZIP & Containers (R/W/T, AES-256)**: `.zip`, `.cbz`, `.jar`, `.war`, `.ear`, `.apk`, `.aab`, `.ipa`, `.xpi`, `.crx`, `.vsix`, `.nupkg`, `.whl`, `.epub`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.3mf`, `.kmz`, `.appx`, `.msix`, and 300+ ZIP-based containers.
- **7-Zip (R/W/T, AES-256)**: `.7z`, `.cb7`
- **TAR & Compressed TAR (R/W/T)**: `.tar`, `.gem`, `.ova`, `.cbt`, `.tar.gz`/`.tgz`/`.crate`, `.tar.zst`/`.tzst`, `.tar.xz`/`.txz`, `.tar.lzma`/`.tlzma`/`.tlz`, `.tar.bz2`/`.tbz2`/`.tb2`/`.tbz`, `.tar.bz3`/`.tbz3`/`.tb3`, `.tar.lz4`/`.tlz4`, `.tar.br`/`.tbr`, `.tar.sz`/`.tsz`, `.tar.lz`, `.tar.lzo`/`.tzo`
- **Single-File Streams (R/W/T)**: `.gz`/`.gzip`/`.svgz`/`.emz`/`.wmz`, `.zst`/`.zstd`, `.xz`, `.lzma`, `.bz2`/`.bzip2`, `.bz3`/`.bzip3`, `.lz4`, `.br`/`.brotli`, `.sz`/`.snappy`, `.zlib`/`.zz`, `.deflate`, `.lz`/`.lzip`, `.lzo`/`.lzop`, `.zpaq`
- **Text Encodings (R/W/T)**: `.uu`/`.uue`, `.xxe`, `.b64`, `.yenc`/`.ync`, `.hqx`
- **Unix, Package & Windows Archives**: `.ar`/`.a`/`.deb`/`.udeb` (R/W/T), `.cpio` & `.cpio.gz`/`.zst`/`.xz`/`.lzma`/`.bz2`/`.bz3`/`.lz4`/`.br`/`.lzo` (R/W/T), `.rpm` (R/-/T), `.cab`/`.msu`/`.diagcab`/`.themepack` (R/W/T), `.wim`/`.esd`/`.swm` (R/W/T)
- **Game, Developer & Firmware**: `.asar` (R/W/T), `.wad`/`.iwad`/`.pwad` (R/W/T), `.vpk`, `.bsa`/`.ba2`, `.grf`, `.mpq`, `.simg`, `.bootimg`/`.boot.img`/`.recovery.img`, `.fw`/`.rom` (carver), `.swf`, `.shar`, `.uimage`, `.par2`, `.bkf`, `.dar`
- **Scientific & Data Containers**: `.npy`, `.fits`/`.fit`, `.h5`/`.hdf5`, `.parquet`, `.orc`, `.avro`, `.bag` (ROS), `.vbm`/`.vbk` (Veeam)
- **Filesystem, Disc & VM Images**: `.squashfs`/`.sqfs`/`.sfs`/`.sqsh`/`.snap` (R/W/T), `.iso`, `.cso`, `.isz`, `.chd`, `.dmg`/`.udif` (with HFS+ catalog extraction), `.xar`/`.pkg`/`.xip`, `.fat`/`.vfd`/`.ima`, `.ext2`/`.ext3`/`.ext4`, `.ntfs`, `.gpt`/`.mbr`/`.raw`/`.vhd`, `.vhdx`, `.qcow2`/`.qcow`, `.vdi`, `.vmdk`
- **Mail, Help, OLE2 & SFX (R/-/T)**: `.eml`/`.mht`/`.mhtml`/`.mbox`, `.tnef`, `.chm`/`.chi`, `.msi`/`.msp`/`.mst`/`.doc`/`.xls`/`.ppt`/`.msg`, `.exe`/`.sfx` (ZIP/7z/NSIS/Inno)
- **RAR, LHA, Multi-Volume & Retro/Mac Formats (R/-/T)**: `.rar`/`.cbr`/`.r00`, `.001`/`.z01`, `.lha`/`.lzh`, `.sit`/`.sitx`, `.cpt`, `.macbin`, `.arj`, `.arc`/`.ark`, `.ace`/`.cba`, `.zoo`, `.ha`, `.hyp`, `.sqz`, `.uc2`, `.sq`/`.sq2`, `.z`/`.tar.z`/`.taz`, `.lzx`, `.dms`, `.adf`, `.hdf`, `.d64`, `.t64`, `.lnx`, `.atr`, `.img`, `.st`, `.ice`

## CLI Quick Start (`rb`)

```powershell
# List all 109 format handlers & 602 extensions
cargo run -p rustbucket-cli -- formats

# Inspect, list, test, or extract (supports --password and --entry filters)
cargo run -p rustbucket-cli -- list archive.7z --password secret
cargo run -p rustbucket-cli -- extract archive.7z.001 -o ./out --password secret --entry src/
cargo run -p rustbucket-cli -- batch-extract *.zip -o ./out --subfolder

# Create or convert between any formats
cargo run -p rustbucket-cli -- create out.tar.zst ./src ./Cargo.toml --level 6
cargo run -p rustbucket-cli -- convert legacy.rar modern.tar.zst

# Compare archives, hash files, split/join, benchmark, and secure wipe
cargo run -p rustbucket-cli -- diff v1.zip v2.zip
cargo run -p rustbucket-cli -- hash archive.tar.zst
cargo run -p rustbucket-cli -- split big.iso -s 100M -o ./parts
cargo run -p rustbucket-cli -- join ./parts/big.iso.001 -o restored.iso
cargo run -p rustbucket-cli -- bench --size-kb 512
cargo run -p rustbucket-cli -- wipe ./sensitive.bin --passes 3

# Launch the desktop GUI
cargo run -p rustbucket-gui
```
