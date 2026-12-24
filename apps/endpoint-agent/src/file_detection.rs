use crate::scan::{hex_digest, read_regular};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yara_x::{Compiler, Rules, Scanner};

const MAX_TARGET: u64 = 16 * 1024 * 1024;
const MAX_SOURCE: u64 = 2 * 1024 * 1024;
const MAX_RULE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SOURCES: usize = 8192;
const LOCAL_RULES: &str = include_str!("../../../rules/esp-static.yar");

pub struct RuleSet {
    rules: Rules,
    sources_loaded: usize,
    sources_with_errors: usize,
}

impl RuleSet {
    pub fn load(directory: Option<&Path>) -> io::Result<Self> {
        let mut compiler = Compiler::new();
        compiler.enable_includes(false);
        compiler.new_namespace("esp");
        compiler.add_source(LOCAL_RULES).map_err(io::Error::other)?;
        let mut sources_loaded = 1;
        let mut sources_with_errors = 0;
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
    let data = read_regular(target, MAX_TARGET)?;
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
        heuristic_signals: indicators(target, &data),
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
    targets: Vec<PathBuf>,
    yara_directory: Option<PathBuf>,
}

#[derive(Default, Serialize)]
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
}

impl ScanSummary {
    fn error() -> Self {
        Self {
            configuration_error: true,
            ..Self::default()
        }
    }
}

fn scan_schedule(config: &[u8]) -> io::Result<(ScanSummary, Duration)> {
    let config: ScanConfig = serde_json::from_slice(config)?;
    if !(5..=10_080).contains(&config.interval_minutes)
        || !(1..=32).contains(&config.targets.len())
        || config.targets.iter().any(|target| !target.is_absolute())
        || config
            .yara_directory
            .as_ref()
            .is_some_and(|directory| !directory.is_absolute())
    {
        return Err(io::Error::other(
            "Expected a 5–10080 minute interval and 1–32 absolute file paths",
        ));
    }
    let rules = RuleSet::load(config.yara_directory.as_deref())?;
    let mut scanner = rules.scanner();
    let mut summary = ScanSummary {
        targets: config.targets.len(),
        yara_sources_loaded: rules.sources_loaded,
        yara_sources_with_errors: rules.sources_with_errors,
        ..ScanSummary::default()
    };
    let deadline = Instant::now() + Duration::from_secs(45);
    for target in config.targets {
        if Instant::now() >= deadline {
            break;
        }
        match detect(&mut scanner, &target) {
            Ok(result) => {
                summary.scanned += 1;
                summary.yara_hits += usize::from(!result.yara_matches.is_empty());
                summary.heuristic_hits += usize::from(!result.heuristic_signals.is_empty());
            }
            Err(error) => eprintln!("Scheduled file scan failed: {error}"),
        }
    }
    summary.failed = summary.targets - summary.scanned;
    Ok((summary, Duration::from_secs(config.interval_minutes * 60)))
}

pub struct ScanSchedule {
    config: Option<PathBuf>,
    next: Instant,
    worker: Option<JoinHandle<(Option<ScanSummary>, Duration)>>,
    pub pending: Option<ScanSummary>,
}

impl ScanSchedule {
    pub fn new(config: Option<PathBuf>) -> Self {
        Self {
            config,
            next: Instant::now(),
            worker: None,
            pending: None,
        }
    }

    pub fn poll(&mut self) {
        let Some(config) = &self.config else { return };
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let (result, interval) = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| (Some(ScanSummary::error()), Duration::from_secs(300)));
            if let Some(mut result) = result {
                result.completed_at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                self.pending = Some(result);
            }
            self.next = Instant::now() + interval;
        }
        if self.worker.is_none() && Instant::now() >= self.next {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Ok(())
        })();
        if target.exists() {
            std::fs::remove_file(target)?;
        }
        std::fs::remove_dir(root)?;
        result
    }
}
