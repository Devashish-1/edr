use crate::scan::{hex_digest, read_regular};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yara_x::{Compiler, Rules, Scanner};

const MAX_TARGET: u64 = 16 * 1024 * 1024;
const MAX_SOURCE: u64 = 2 * 1024 * 1024;
const MAX_RULE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SOURCES: usize = 8192;
const MAX_SCAN_FILES: usize = 256;
const MAX_WALK_ENTRIES: usize = 4096;
const LOCAL_RULES: &str = include_str!("../../../rules/esp-static.yar");

pub struct RuleSet {
    rules: Rules,
    sources_loaded: usize,
    sources_with_errors: usize,
}

impl RuleSet {
    pub fn load(directory: Option<&Path>) -> io::Result<Self> {
        Self::load_with_signed(directory, None)
    }

    fn load_with_signed(directory: Option<&Path>, signed: Option<&SignedYara>) -> io::Result<Self> {
        let mut compiler = Compiler::new();
        compiler.enable_includes(false);
        for variable in ["filename", "filepath", "extension"] {
            compiler
                .define_global(variable, "")
                .map_err(io::Error::other)?;
        }
        compiler.new_namespace("esp");
        compiler.add_source(LOCAL_RULES).map_err(io::Error::other)?;
        let mut sources_loaded = 1;
        let mut sources_with_errors = 0;
        if let Some(signed) = signed {
            let data = signed.verified_source()?;
            let source = std::str::from_utf8(&data).map_err(io::Error::other)?;
            compiler.new_namespace("signed");
            compiler
                .add_source(source.trim_start_matches('\u{feff}'))
                .map_err(io::Error::other)?;
            sources_loaded += 1;
        }
        if let Some(directory) = directory {
            let mut paths = Vec::new();
            for entry in directory.read_dir()? {
                let path = entry?.path();
                if !matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yar" | "yara")
                ) {
                    continue;
                }
                if paths.len() == MAX_SOURCES {
                    return Err(io::Error::other("YARA source count exceeds its limit"));
                }
                paths.push(path);
            }
            paths.sort();
            let mut total = 0;
            for (index, path) in paths.into_iter().enumerate() {
                let result = (|| {
                    let data = read_regular(&path, MAX_SOURCE)?;
                    total += data.len();
                    let source = std::str::from_utf8(&data).map_err(io::Error::other)?;
                    let name = path.file_stem().unwrap_or_default().to_string_lossy();
                    let name: String = name
                        .chars()
                        .take(100)
                        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
                        .collect();
                    compiler.new_namespace(&format!("source_{index}_{name}"));
                    compiler
                        .add_source(source.trim_start_matches('\u{feff}'))
                        .map_err(io::Error::other)?;
                    Ok::<_, io::Error>(())
                })();
                if total > MAX_RULE_BYTES {
                    return Err(io::Error::other(
                        "YARA sources exceed the 64 MiB total limit",
                    ));
                }
                match result {
                    Ok(()) => sources_loaded += 1,
                    Err(error) => {
                        sources_with_errors += 1;
                        eprintln!("YARA source error {}: {error}", path.display());
                    }
                }
            }
        }
        Ok(Self {
            rules: compiler.build(),
            sources_loaded,
            sources_with_errors,
        })
    }

    fn scanner(&self) -> Scanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(Duration::from_secs(3)).fast_scan(true);
        scanner
    }
}

#[derive(Serialize)]
pub struct Detection {
    sha256: String,
    bytes_read: usize,
    yara_matches: Vec<String>,
    yara_matches_truncated: bool,
    heuristic_signals: Vec<&'static str>,
}

fn indicators(target: &Path, data: &[u8]) -> Vec<&'static str> {
    let mut signals = Vec::new();
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut parts = name.rsplit('.');
    let last = parts.next();
    let previous = parts.next();
    let executable = matches!(
        last,
        Some("exe" | "scr" | "com" | "bat" | "cmd" | "js" | "vbs" | "ps1" | "lnk")
    );
    if executable
        && matches!(
            previous,
            Some("pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "png" | "txt")
        )
    {
        signals.push("document_double_extension");
    }
    let is_pe = data.starts_with(b"MZ")
        && data.get(60..64).and_then(|offset| {
            let offset = u32::from_le_bytes(offset.try_into().ok()?) as usize;
            data.get(offset..offset.checked_add(4)?)
        }) == Some(b"PE\0\0");
    if is_pe
        && !matches!(
            last,
            Some("exe" | "dll" | "scr" | "sys" | "ocx" | "cpl" | "efi" | "drv" | "mui")
        )
    {
        signals.push("pe_with_unexpected_extension");
    }
    signals
}

fn detect(scanner: &mut Scanner<'_>, target: &Path) -> io::Result<Detection> {
    let target = std::path::absolute(target)?;
    let data = read_regular(&target, MAX_TARGET)?;
    let filename = target.file_name().unwrap_or_default().to_string_lossy();
    let filepath = target.to_string_lossy();
    let extension = target
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    for (name, value) in [
        ("filename", filename.as_ref()),
        ("filepath", filepath.as_ref()),
        ("extension", extension.as_str()),
    ] {
        scanner.set_global(name, value).map_err(io::Error::other)?;
    }
    let results = scanner.scan(&data).map_err(io::Error::other)?;
    let mut matches = results.matching_rules();
    let yara_matches = matches
        .by_ref()
        .take(64)
        .map(|rule| format!("{}:{}", rule.namespace(), rule.identifier()))
        .collect();
    Ok(Detection {
        sha256: hex_digest(&Sha256::digest(&data)),
        bytes_read: data.len(),
        yara_matches,
        yara_matches_truncated: matches.next().is_some(),
        heuristic_signals: indicators(&target, &data),
    })
}

pub fn scan(target: &Path, directory: Option<&Path>) -> io::Result<serde_json::Value> {
    let rules = RuleSet::load(directory)?;
    let detection = detect(&mut rules.scanner(), target)?;
    Ok(serde_json::json!({
        "detection": detection,
        "yara_sources_loaded": rules.sources_loaded,
        "yara_sources_with_errors": rules.sources_with_errors,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanConfig {
    interval_minutes: u64,
    #[serde(default)]
    scan_removable_on_insert: bool,
    #[serde(default)]
    targets: Vec<PathBuf>,
    #[serde(default)]
    directories: Vec<PathBuf>,
    yara_directory: Option<PathBuf>,
    signed_yara: Option<SignedYara>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedYara {
    source: Option<PathBuf>,
    signature: Option<PathBuf>,
    source_url: Option<String>,
    signature_url: Option<String>,
    public_key: PathBuf,
}

impl SignedYara {
    fn verified_source(&self) -> io::Result<Vec<u8>> {
        if !self.public_key.is_absolute() {
            return Err(io::Error::other(
                "Signed YARA public key path must be absolute",
            ));
        }
        let key = read_regular(&self.public_key, 65)?;
        let key = VerifyingKey::from_sec1_bytes(&key)
            .map_err(|_| io::Error::other("Invalid signed YARA public key"))?;
        let (source, signature) = match (
            &self.source,
            &self.signature,
            &self.source_url,
            &self.signature_url,
        ) {
            (Some(source), Some(signature), None, None)
                if source.is_absolute() && signature.is_absolute() =>
            {
                (
                    read_regular(source, MAX_SOURCE)?,
                    read_regular(signature, 64)?,
                )
            }
            (None, None, Some(source), Some(signature)) => {
                let source = rule_url(source)?;
                let signature = rule_url(signature)?;
                if source.origin() != signature.origin() {
                    return Err(io::Error::other(
                        "Rule and signature URLs must share an HTTPS origin",
                    ));
                }
                let client = crate::agent_client()
                    .map_err(|_| io::Error::other("Could not initialize rule downloader"))?;
                (
                    download_rule_bytes(&client, source, MAX_SOURCE)?,
                    download_rule_bytes(&client, signature, 64)?,
                )
            }
            _ => {
                return Err(io::Error::other(
                    "Provide either absolute signed rule paths or both HTTPS rule URLs",
                ))
            }
        };
        let signature = Signature::from_slice(&signature)
            .map_err(|_| io::Error::other("Invalid signed YARA signature format"))?;
        key.verify(&source, &signature)
            .map_err(|_| io::Error::other("Signed YARA verification failed"))?;
        Ok(source)
    }
}

fn rule_url(input: &str) -> io::Result<reqwest::Url> {
    let url =
        reqwest::Url::parse(input).map_err(|_| io::Error::other("Invalid rule download URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(io::Error::other(
            "Rule downloads require an HTTPS URL without credentials or a fragment",
        ));
    }
    Ok(url)
}

fn download_rule_bytes(
    client: &reqwest::blocking::Client,
    url: reqwest::Url,
    limit: u64,
) -> io::Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .map_err(|_| io::Error::other("Rule download failed"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(io::Error::other(format!(
            "Rule download returned HTTP {}",
            response.status()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(io::Error::other("Rule download exceeds its size limit"));
    }
    let mut bytes = Vec::new();
    response.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("Rule download exceeds its size limit"));
    }
    Ok(bytes)
}

#[derive(Default, Deserialize, Serialize)]
pub struct ScanSummary {
    completed_at: u64,
    targets: usize,
    scanned: usize,
    failed: usize,
    yara_hits: usize,
    heuristic_hits: usize,
    yara_sources_loaded: usize,
    yara_sources_with_errors: usize,
    configuration_error: bool,
    selection_limited: bool,
}

impl ScanSummary {
    fn mark_completed(&mut self) {
        self.completed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }

    fn error() -> Self {
        Self {
            configuration_error: true,
            ..Self::default()
        }
    }
}

fn scan_paths(config: &ScanConfig) -> io::Result<(Vec<PathBuf>, bool)> {
    use std::collections::BTreeSet;
    let mut targets: BTreeSet<_> = config.targets.iter().cloned().collect();
    let mut directories: Vec<_> = config
        .directories
        .iter()
        .cloned()
        .map(|path| (path, 0))
        .collect();
    let mut visited_entries = 0;
    let mut limited = false;
    while let Some((path, depth)) = directories.pop() {
        if depth >= 16 {
            limited = true;
            continue;
        }
        if !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir() && !is_link(&meta)) {
            if depth == 0 {
                return Err(io::Error::other(
                    "A scan root is unreadable or is not a regular directory",
                ));
            }
            limited = true;
            continue;
        }
        let entries = match path.read_dir() {
            Ok(entries) => entries,
            Err(error) if depth == 0 => return Err(error),
            Err(_) => {
                limited = true;
                continue;
            }
        };
        let mut paths = Vec::new();
        for entry in entries {
            if visited_entries == MAX_WALK_ENTRIES {
                limited = true;
                break;
            }
            visited_entries += 1;
            match entry {
                Ok(entry) => paths.push(entry.path()),
                Err(_) => limited = true,
            }
        }
        paths.sort();
        for path in paths {
            if targets.len() == MAX_SCAN_FILES {
                return Ok((targets.into_iter().collect(), true));
            }
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if !is_link(&meta) && meta.is_dir() => directories.push((path, depth + 1)),
                Ok(meta) if !is_link(&meta) && meta.is_file() => {
                    targets.insert(path);
                }
                Ok(_) => {}
                Err(_) => limited = true,
            }
        }
        if visited_entries == MAX_WALK_ENTRIES && !directories.is_empty() {
            limited = true;
            break;
        }
    }
    Ok((targets.into_iter().collect(), limited))
}

fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        return meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

fn scan_schedule(config: &[u8]) -> io::Result<(ScanSummary, Duration)> {
    scan_selection(config, None)
}

#[derive(Serialize)]
struct ScanTargetReport {
    path: String,
    status: &'static str,
    detection: Option<Detection>,
}

#[derive(Serialize)]
pub struct LocalScanReport {
    #[serde(flatten)]
    summary: ScanSummary,
    results: Vec<ScanTargetReport>,
}

fn scan_selection(
    config: &[u8],
    results: Option<&mut Vec<ScanTargetReport>>,
) -> io::Result<(ScanSummary, Duration)> {
    let config: ScanConfig = serde_json::from_slice(config)?;
    scan_config_selection(config, results)
}

fn scan_config_selection(
    config: ScanConfig,
    mut results: Option<&mut Vec<ScanTargetReport>>,
) -> io::Result<(ScanSummary, Duration)> {
    if config.signed_yara.is_some() && config.yara_directory.is_some() {
        return Err(io::Error::other(
            "Choose signed_yara or yara_directory, not both",
        ));
    }
    if !(5..=10_080).contains(&config.interval_minutes)
        || !(1..=32).contains(&(config.targets.len() + config.directories.len()))
        || config
            .targets
            .iter()
            .chain(&config.directories)
            .any(|target| !target.is_absolute())
        || config
            .yara_directory
            .as_ref()
            .is_some_and(|directory| !directory.is_absolute())
    {
        return Err(io::Error::other(
            "Expected a 5–10080 minute interval and 1–32 absolute file or folder paths",
        ));
    }
    let (targets, selection_limited) = scan_paths(&config)?;
    let rules = RuleSet::load_with_signed(
        config.yara_directory.as_deref(),
        config.signed_yara.as_ref(),
    )?;
    let mut scanner = rules.scanner();
    let mut summary = ScanSummary {
        targets: targets.len(),
        selection_limited,
        yara_sources_loaded: rules.sources_loaded,
        yara_sources_with_errors: rules.sources_with_errors,
        ..ScanSummary::default()
    };
    let deadline = Instant::now() + Duration::from_secs(45);
    for target in targets {
        if Instant::now() >= deadline {
            summary.selection_limited = true;
            break;
        }
        match detect(&mut scanner, &target) {
            Ok(result) => {
                summary.scanned += 1;
                summary.yara_hits += usize::from(!result.yara_matches.is_empty());
                summary.heuristic_hits += usize::from(!result.heuristic_signals.is_empty());
                if let Some(reports) = results.as_deref_mut() {
                    reports.push(ScanTargetReport {
                        path: target.to_string_lossy().into_owned(),
                        status: "scanned",
                        detection: Some(result),
                    });
                }
            }
            Err(error) => {
                eprintln!("File scan failed: {error}");
                if let Some(reports) = results.as_deref_mut() {
                    reports.push(ScanTargetReport {
                        path: target.to_string_lossy().into_owned(),
                        status: "failed",
                        detection: None,
                    });
                }
            }
        }
    }
    summary.failed = summary.targets - summary.scanned;
    Ok((summary, Duration::from_secs(config.interval_minutes * 60)))
}

pub fn scan_config_now(path: &Path) -> io::Result<LocalScanReport> {
    let config = read_regular(path, 64 * 1024)?;
    let mut results = Vec::new();
    let (mut summary, _) = scan_selection(&config, Some(&mut results))?;
    summary.mark_completed();
    Ok(LocalScanReport { summary, results })
}

pub struct ScanSchedule {
    config: Option<PathBuf>,
    next: Instant,
    worker: Option<JoinHandle<(Option<ScanSummary>, Duration)>>,
    worker_is_removable: bool,
    central_interval: Option<Duration>,
    mounts: Option<crate::removable::Mounts>,
    queued_mounts: std::collections::BTreeSet<PathBuf>,
}

impl ScanSchedule {
    pub fn new(config: Option<PathBuf>, startup_delay: Duration) -> Self {
        let mounts = config
            .as_deref()
            .and_then(|path| read_regular(path, 64 * 1024).ok())
            .and_then(|bytes| serde_json::from_slice::<ScanConfig>(&bytes).ok())
            .filter(|config| config.scan_removable_on_insert)
            .map(|_| {
                let mut mounts = crate::removable::Mounts::default();
                mounts.poll();
                mounts
            });
        Self {
            config,
            next: Instant::now() + startup_delay,
            worker: None,
            worker_is_removable: false,
            central_interval: None,
            mounts,
            queued_mounts: Default::default(),
        }
    }

    pub fn set_central_interval(&mut self, minutes: Option<u64>) {
        let interval = minutes
            .filter(|minutes| (5..=10_080).contains(minutes))
            .map(|minutes| Duration::from_secs(minutes * 60));
        if interval != self.central_interval {
            self.central_interval = interval;
            if let Some(interval) = interval {
                self.next = self.next.min(Instant::now() + interval);
            }
        }
    }

    pub fn poll_removable(&mut self) {
        let (Some(mounts), Some(config)) = (&mut self.mounts, &self.config) else {
            return;
        };
        let Some((present, added)) = mounts.poll() else {
            return;
        };
        self.queued_mounts.retain(|path| present.contains(path));
        self.queued_mounts.extend(added);
        // Share the existing worker, and give an overdue scheduled scan priority.
        if self.worker.is_some() || Instant::now() >= self.next || self.queued_mounts.is_empty() {
            return;
        }
        let config = config.clone();
        let queued = std::mem::take(&mut self.queued_mounts);
        self.worker_is_removable = true;
        self.worker = Some(thread::spawn(move || {
            let result = (|| -> io::Result<Option<ScanSummary>> {
                let bytes = read_regular(&config, 64 * 1024)?;
                let config: ScanConfig = serde_json::from_slice(&bytes)?;
                let Some(present) = crate::removable::present() else {
                    return Ok(None);
                };
                scan_mounted_roots(config, queued.intersection(&present).cloned().collect())
            })();
            let summary = match result {
                Ok(result) => result,
                Err(error) => {
                    eprintln!("Removable drive scan unavailable: {error}");
                    Some(ScanSummary::error())
                }
            };
            (summary, Duration::ZERO)
        }));
    }

    pub fn poll(&mut self) -> Option<(ScanSummary, Option<Duration>)> {
        let config = self.config.as_ref()?;
        let mut completed = None;
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let (result, interval) = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| (Some(ScanSummary::error()), Duration::from_secs(300)));
            let interval = (!self.worker_is_removable).then(|| {
                if result
                    .as_ref()
                    .is_some_and(|summary| !summary.configuration_error)
                {
                    self.central_interval.unwrap_or(interval)
                } else {
                    interval
                }
            });
            if let Some(mut result) = result {
                result.mark_completed();
                completed = Some((result, interval));
            }
            if let Some(interval) = interval {
                self.next = Instant::now() + interval;
            }
        }
        if self.worker.is_none() && Instant::now() >= self.next {
            self.worker_is_removable = false;
            let config = config.clone();
            self.worker = Some(thread::spawn(move || {
                let retry = Duration::from_secs(300);
                let config = match read_regular(&config, 64 * 1024) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return (None, retry),
                    contents => contents,
                };
                match config.and_then(|contents| scan_schedule(&contents)) {
                    Ok((result, interval)) => (Some(result), interval),
                    Err(error) => {
                        eprintln!("Scheduled file scan unavailable: {error}");
                        (Some(ScanSummary::error()), retry)
                    }
                }
            }));
        }
        completed
    }
}

fn scan_mounted_roots(
    mut config: ScanConfig,
    roots: Vec<PathBuf>,
) -> io::Result<Option<ScanSummary>> {
    if !config.scan_removable_on_insert || roots.is_empty() {
        return Ok(None);
    }
    config.targets.clear();
    config.directories = roots;
    scan_config_selection(config, None).map(|(summary, _)| Some(summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_download_requires_https_and_rejects_oversized_body() -> io::Result<()> {
        use std::{io::Write, net::TcpListener};
        assert!(rule_url("https://rules.example/pack.yar").is_ok());
        for url in [
            "http://rules.example/pack.yar",
            "https://user@rules.example/pack.yar",
            "https://rules.example/pack.yar#fragment",
        ] {
            assert!(rule_url(url).is_err());
        }
        // Exercise the transport body cap with a disposable loopback fixture.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let origin = format!("http://{}", listener.local_addr()?);
        let server = thread::spawn(move || -> io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut request = [0; 1024];
            stream.read(&mut request)?;
            stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n123456789")
        });
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(io::Error::other)?;
        let result = download_rule_bytes(&client, origin.parse().unwrap(), 8);
        server.join().unwrap()?;
        assert_eq!(
            result.unwrap_err().to_string(),
            "Rule download exceeds its size limit"
        );
        Ok(())
    }

    #[test]
    fn scheduled_signed_rules_reject_modified_source() -> io::Result<()> {
        use p256::ecdsa::{signature::Signer, SigningKey};
        let root = std::env::temp_dir().join(format!("esp-signed-rules-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root)?;
        let target = root.join("fixture.txt");
        let source = root.join("fixture.yar");
        let signature = root.join("fixture.sig");
        let public_key = root.join("fixture.pub");
        let result = (|| {
            let rules = br#"rule Fixture { strings: $s = "ESP signed smoke fixture"
                condition: $s and filename == "fixture.txt" and filepath endswith "fixture.txt" and extension == ".txt" }"#;
            let test_key = SigningKey::from_slice(&[1; 32]).unwrap();
            let detached: Signature = test_key.sign(rules);
            std::fs::write(&source, rules)?;
            std::fs::write(&signature, detached.to_bytes())?;
            std::fs::write(
                &public_key,
                test_key.verifying_key().to_sec1_point(false).as_bytes(),
            )?;
            std::fs::write(&target, b"ESP signed smoke fixture")?;
            let config = serde_json::json!({
                "interval_minutes": 5, "targets": [&target],
                "signed_yara": { "source": &source, "signature": &signature, "public_key": &public_key },
            }).to_string();
            let (summary, _) = scan_schedule(config.as_bytes())?;
            assert_eq!(summary.yara_hits, 1);
            std::fs::write(&source, b"rule Fixture { condition: false }")?;
            assert_eq!(
                scan_schedule(config.as_bytes()).err().unwrap().to_string(),
                "Signed YARA verification failed"
            );
            Ok(())
        })();
        for path in [&target, &source, &signature, &public_key] {
            if path.exists() {
                std::fs::remove_file(path)?;
            }
        }
        std::fs::remove_dir(root)?;
        result
    }

    #[test]
    fn scheduled_scan_counts_matches_and_unreadable_targets() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("esp-scan-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root)?;
        let target = root.join("fixture.pdf.cmd");
        let result = (|| {
            std::fs::write(
                &target,
                b"powershell -EncodedCommand example -WindowStyle Hidden",
            )?;
            let config = serde_json::json!({
                "interval_minutes": 5,
                "targets": [&target, &root.join("missing.txt")],
            });
            let (summary, interval) = scan_schedule(config.to_string().as_bytes())?;
            assert_eq!(interval, Duration::from_secs(300));
            assert_eq!(summary.targets, 2);
            assert_eq!(summary.scanned, 1);
            assert_eq!(summary.failed, 1);
            assert_eq!(summary.yara_hits, 1);
            assert_eq!(summary.heuristic_hits, 1);
            let config = serde_json::json!({
                "interval_minutes": 5,
                "directories": [&root],
            });
            let (folder_summary, _) = scan_schedule(config.to_string().as_bytes())?;
            assert_eq!(folder_summary.scanned, 1);
            assert_eq!(folder_summary.yara_hits, 1);
            assert!(!folder_summary.selection_limited);
            let mut mount_config: ScanConfig = serde_json::from_value(config)?;
            assert!(scan_mounted_roots(
                serde_json::from_str(r#"{"interval_minutes":5}"#)?,
                vec![root.clone()]
            )?
            .is_none());
            mount_config.scan_removable_on_insert = true;
            mount_config
                .targets
                .push(root.join("not-a-mounted-target.txt"));
            let mounted = scan_mounted_roots(mount_config, vec![root.clone()])?.unwrap();
            assert_eq!(mounted.scanned, 1);
            assert_eq!(mounted.failed, 0);
            assert_eq!(mounted.yara_hits, 1);
            Ok(())
        })();
        if target.exists() {
            std::fs::remove_file(target)?;
        }
        std::fs::remove_dir(root)?;
        result
    }
}
