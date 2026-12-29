use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_BLOB: u64 = MAX_FILE + 64 * 1024;
const FORMAT: &[u8] = b"ESP-BACKUP\0\x01";

fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "input must be a regular, non-reparse file",
        ));
    }
    if metadata.len() > limit {
        return Err(io::Error::other("input exceeds the file size limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("input exceeds the file size limit"));
    }
    Ok(bytes)
}

fn publish_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Write and flush in the destination directory, then publish without replacing an existing file.
    let temporary = path.with_file_name(format!(".esp-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::hard_link(&temporary, path));
    let cleanup = fs::remove_file(&temporary);
    result.and(cleanup)
}

pub fn create(source: &Path, archive: &Path) -> io::Result<()> {
    let bytes = read_regular(source, MAX_FILE)?;
    let mut envelope = Vec::with_capacity(FORMAT.len() + 32 + bytes.len());
    envelope.extend_from_slice(FORMAT);
    envelope.extend_from_slice(&Sha256::digest(&bytes));
    envelope.extend_from_slice(&bytes);
    let encrypted = crate::service::crypt_user(&envelope, true)?;
    publish_new(archive, &encrypted)
}

pub fn restore(archive: &Path, destination: &Path) -> io::Result<()> {
    let encrypted = read_regular(archive, MAX_BLOB)?;
    let envelope = crate::service::crypt_user(&encrypted, false)?;
    let (checksum, file) = envelope
        .strip_prefix(FORMAT)
        .and_then(|bytes| bytes.split_at_checked(32))
        .ok_or_else(|| io::Error::other("not an ESP backup"))?;
    if file.len() as u64 > MAX_FILE || Sha256::digest(file).as_slice() != checksum {
        return Err(io::Error::other("backup integrity verification failed"));
    }
    publish_new(destination, file)
}

#[cfg(test)]
#[test]
fn encrypts_and_restores_without_overwriting() -> io::Result<()> {
    let folder = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&folder)?;
    let result = (|| {
        let source = folder.join("source");
        let archive = folder.join("archive");
        let output = folder.join("output");
        let contents = b"benign file backup fixture";
        fs::write(&source, contents)?;
        create(&source, &archive)?;
        assert!(!fs::read(&archive)?
            .windows(contents.len())
            .any(|window| window == contents));
        restore(&archive, &output)?;
        assert_eq!(fs::read(&output)?, contents);
        assert!(restore(&archive, &output).is_err());
        assert_eq!(fs::read(&output)?, contents);
        let mut damaged = fs::read(&archive)?;
        damaged.truncate(damaged.len() / 2);
        fs::write(&archive, damaged)?;
        assert!(restore(&archive, &folder.join("rejected")).is_err());
        assert!(!folder.join("rejected").exists());
        Ok(())
    })();
    fs::remove_dir_all(folder)?;
    result
}
