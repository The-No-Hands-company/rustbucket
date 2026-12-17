# Changelog

## [1.0.0] - 2026-12-17

### Highlights
- **109 format handlers and 602 supported file extensions** across archives, streams, packages, filesystems, VM/disk images, firmware, mail/OLE2 containers, and scientific/columnar formats.
- **Unified Core (`rustbucket-core`)**:
  - AES-256 encryption & encrypted-header inspection for ZIP and 7z (`list`, `info`, `test`, `extract`, `create`).
  - Multi-volume archive support (`.001`, `.z01`, `.part01.rar`, `.r00`).
  - Chained extraction for `.msi` embedded CAB (`cfb -> cab`), `.dmg` HFS+/HFSX catalog B-trees, NSIS `EW_ENTRIES` / Inno Setup Zlib streams, and `ANDROID!` boot images.
  - Full Reed-Solomon `.par2` GF(2^16) parity creation, verification, and file repair (`create_par2`, `verify_par2`, `repair_par2`).
  - In-place `add_to_archive` and `delete_from_archive` for writable multi-file formats.
  - Utilities: CRC32/SHA-256 hashing, split/join, archive diffing, codec benchmarking, and secure file wipe.
- **CLI (`rb`)**: Full command-line interface (`list`, `info`, `extract`, `create`, `convert`, `test`, `diff`, `batch-extract`, `par2-create`, `par2-verify`, `par2-repair`, `shell-install`, `shell-uninstall`).
- **Native Desktop GUI (`rustbucket-gui`)**:
  - Multi-tab workspace, collapsible folder tree, docked right-hand inspector (text, hex dump, inline PNG/JPEG/GIF/BMP/WebP preview), Light/Dark theme, persistent cross-platform config, startup file arg, structured filter chips, drop-to-archive, and native Windows COM `IDropSource`/`DoDragDrop` drag-out.
- **Size-Optimized Release Builds**: `rb.exe` (~10.6 MB) and `rustbucket-gui.exe` (~14.2 MB) with LTO, `opt-level = "z"`, and symbol stripping.
