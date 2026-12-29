use serde::Serialize;

#[derive(Serialize)]
pub struct CanaryStatus {
    state: &'static str,
}

#[cfg(windows)]
pub fn collect() -> Option<CanaryStatus> {
    let path = std::env::var_os("ESP_CANARY_PATH");
    let digest = std::env::var("ESP_CANARY_SHA256").ok();
    match (path, digest) {
        (None, None) => None,
        (Some(path), Some(digest)) => Some(check(std::path::Path::new(&path), &digest)),
        _ => Some(CanaryStatus {
            state: "invalid_configuration",
        }),
    }
}

#[cfg(windows)]
fn check(path: &std::path::Path, expected: &str) -> CanaryStatus {
    use sha2::{Digest, Sha256};
    use std::{
        fs::OpenOptions,
        io::{self, Read},
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    const MAX_BYTES: u64 = 64 * 1024;
    let state = if !path.is_absolute()
        || !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_)))
        || expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        "invalid_configuration"
    } else {
        match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Err(error) if error.kind() == io::ErrorKind::NotFound => "missing",
            Err(_) => "unavailable",
            Ok(file) => match file.metadata() {
                Ok(metadata)
                    if metadata.is_file()
                        && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                        && metadata.len() <= MAX_BYTES =>
                {
                    let mut data = Vec::new();
                    if file.take(MAX_BYTES + 1).read_to_end(&mut data).is_err()
                        || data.len() as u64 > MAX_BYTES
                    {
                        "unavailable"
                    } else if expected
                        .eq_ignore_ascii_case(&crate::scan::hex_digest(&Sha256::digest(&data)))
                    {
                        "intact"
                    } else {
                        "changed"
                    }
                }
                _ => "unavailable",
            },
        }
    };
    CanaryStatus { state }
}

#[cfg(all(windows, test))]
#[test]
fn checks_benign_canary_changes_and_missing_file() -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    let folder = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&folder)?;
    let file = folder.join("canary.txt");
    let baseline = crate::scan::hex_digest(&Sha256::digest(b"canary baseline"));
    let result = (|| {
        assert_eq!(check(&file, &baseline).state, "missing");
        std::fs::write(&file, b"canary baseline")?;
        assert_eq!(check(&file, &baseline).state, "intact");
        std::fs::write(&file, b"benign edit")?;
        assert_eq!(check(&file, &baseline).state, "changed");
        Ok(())
    })();
    std::fs::remove_file(file)?;
    std::fs::remove_dir(folder)?;
    result
}
