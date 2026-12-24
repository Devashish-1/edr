use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Read},
    path::Path,
};

const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    sha256: String,
    name: String,
}

#[derive(Serialize)]
pub struct ScanReport {
    sha256: String,
    bytes_read: u64,
    outcome: &'static str,
    signature: Option<String>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let path = std::path::absolute(path)?;
        if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_)))
        {
            return Err(invalid("scan inputs must be on a drive-letter path"));
        }
        let file = options
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(
                "scan inputs must be regular files, not links or reparse points",
            ));
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        if !path.symlink_metadata()?.is_file() {
            return Err(invalid("scan inputs must be regular files"));
        }
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(invalid("scan inputs must be regular files"));
        }
        Ok(file)
    }
}

pub(crate) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = open_regular(path)?;
    let before = file.metadata()?;
    if before.len() > limit {
        return Err(invalid("scan input exceeds its size limit"));
    }
    let mut bytes = Vec::new();
    file.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err(invalid("scan input changed during read"));
    }
    Ok(bytes)
}

fn load_signatures(mut file: File) -> io::Result<HashMap<String, String>> {
    let mut raw = Vec::new();
    (&mut file)
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid("signature manifest exceeds 1 MiB"));
    }
    let entries: Vec<Signature> = serde_json::from_slice(&raw)?;
    if entries.is_empty() {
        return Err(invalid("signature manifest must not be empty"));
    }
    let mut signatures = HashMap::with_capacity(entries.len());
    for entry in entries {
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid(
                "signature must contain 64 hexadecimal SHA-256 digits",
            ));
        }
        let name = entry.name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(invalid(
                "signature name must have 1 to 128 bytes and no control characters",
            ));
        }
        if signatures
            .insert(entry.sha256.to_ascii_lowercase(), name.to_owned())
            .is_some()
        {
            return Err(invalid("duplicate SHA-256 signature"));
        }
    }
    Ok(signatures)
}

pub fn scan_file(manifest: &Path, target: &Path) -> io::Result<ScanReport> {
    let mut signatures = load_signatures(open_regular(manifest)?)?;
    let mut file = open_regular(target)?;
    let before = file.metadata()?;
    if before.len() > MAX_FILE_BYTES {
        return Err(invalid("target exceeds the 128 MiB scan limit"));
    }
    let mut hash = Sha256::new();
    let mut bounded = file.by_ref().take(MAX_FILE_BYTES + 1);
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = bounded.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    let bytes_read = MAX_FILE_BYTES + 1 - bounded.limit();
    let after = file.metadata()?;
    if bytes_read > MAX_FILE_BYTES
        || bytes_read != before.len()
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err(invalid("target changed while being scanned"));
    }
    let sha256 = hex_digest(&hash.finalize());
    let signature = signatures.remove(&sha256);
    let outcome = if signature.is_some() {
        "signature_match"
    } else {
        "no_signature_match"
    };
    Ok(ScanReport {
        sha256,
        bytes_read,
        outcome,
        signature,
    })
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    let digits = b"0123456789abcdef";
    for &byte in bytes {
        hex.push(char::from(digits[(byte >> 4) as usize]));
        hex.push(char::from(digits[(byte & 0x0f) as usize]));
    }
    hex
}
