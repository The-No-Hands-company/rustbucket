use crate::backend::ArchiveBackend;
use crate::error::{BucketError, Result};
use crate::format::FormatDescriptor;
use crate::types::{
    ArchiveEntry, CreateOptions, EntryKind, ExtractOptions, TestReport, sanitize_entry_path,
};
use mail_parser::MessageParser;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub struct MailBackend;

struct MailPart {
    name: String,
    data: Vec<u8>,
}

fn parse_mail_parts(archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<MailPart>> {
    let raw = std::fs::read(archive_path)?;
    let msg = MessageParser::default()
        .parse(&raw)
        .ok_or_else(|| BucketError::InvalidArchive {
            format: desc.id.0.clone(),
            message: "Failed to parse email / MIME container".into(),
        })?;

    let mut parts = Vec::new();
    if let Some(text) = msg.body_text(0) {
        parts.push(MailPart {
            name: "body.txt".into(),
            data: text.as_bytes().to_vec(),
        });
    }
    if let Some(html) = msg.body_html(0) {
        parts.push(MailPart {
            name: "body.html".into(),
            data: html.as_bytes().to_vec(),
        });
    }
    for (idx, att) in msg.attachments().enumerate() {
        let fname = att
            .attachment_name()
            .map(String::from)
            .unwrap_or_else(|| format!("attachment_{idx}.bin"));
        parts.push(MailPart {
            name: fname,
            data: att.decoded().into_owned(),
        });
    }
    Ok(parts)
}

impl ArchiveBackend for MailBackend {
    fn list(&self, archive_path: &Path, desc: &FormatDescriptor) -> Result<Vec<ArchiveEntry>> {
        let parts = parse_mail_parts(archive_path, desc)?;
        Ok(parts
            .into_iter()
            .map(|p| ArchiveEntry {
                path: p.name,
                kind: EntryKind::File,
                size: p.data.len() as u64,
                compressed_size: None,
                modified: None,
                mode: None,
                crc32: None,
            })
            .collect())
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        desc: &FormatDescriptor,
        opts: &ExtractOptions,
    ) -> Result<usize> {
        let parts = parse_mail_parts(archive_path, desc)?;
        let mut count = 0usize;
        for part in parts {
            if !opts.should_extract(&part.name) {
                continue;
            }
            let rel = sanitize_entry_path(&part.name)?;
            let out_path = dest_dir.join(rel);
            if out_path.exists() && !opts.overwrite {
                return Err(BucketError::AlreadyExists(out_path));
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            out.write_all(&part.data)?;
            count += 1;
        }
        Ok(count)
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
        let parts = parse_mail_parts(archive_path, desc)?;
        Ok(TestReport {
            format_id: desc.id.0.clone(),
            entries_checked: parts.len(),
            ok: true,
            errors: Vec::new(),
        })
    }
}
