# RustBucket Roadmap & Future Scope

Current baseline: **109 format handlers, 602 supported extensions**, unified `rustbucket-core`, CLI (`rb`), and native GUI (`rustbucket-gui`).

## Optional Future Extensions
1. **Legacy & Proprietary Compressed Decoders**
   - StuffIt method 13 / 15 (LZSS+Huffman / Arsenic BWT)
   - Compact Pro LZH+RLE decompression
   - Compressed stream decoding for ACE / ARJ / ZOO / HA beyond header/metadata & `unarc-rs` coverage
   - MPQ PKWARE DCL (`0x08`) & encrypted hash/block table decryption
2. **Parity Repair & Native OS Drag-and-Drop**
   - Full Reed-Solomon `.par2` block verification & file repair via `reedsolomon-rs`
   - Native Windows COM `IDropSource` / `DoDragDrop` drag-out directly from `rustbucket-gui` into Explorer
