use std::path::PathBuf;
use thiserror::Error;

/// Unified error type for all RustBucket core operations.
#[derive(Debug, Error)]
pub enum BucketError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Unsupported archive format for path: {0}")]
    UnsupportedFormat(PathBuf),

    #[error("Unknown format identifier: {0}")]
    UnknownFormatId(String),

    #[error("Operation '{operation}' is not supported for format '{format}'")]
    UnsupportedOperation { format: String, operation: &'static str },

    #[error("Archive is corrupted or invalid ({format}): {message}")]
    InvalidArchive { format: String, message: String },

    #[error("Unsafe archive entry path rejected: {0}")]
    UnsafePath(String),

    #[error("Destination already exists: {0}")]
    AlreadyExists(PathBuf),

    #[error("Backend error ({format}): {message}")]
    Backend { format: String, message: String },
}

pub type Result<T> = std::result::Result<T, BucketError>;
