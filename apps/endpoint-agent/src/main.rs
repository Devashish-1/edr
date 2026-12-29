use reqwest::{blocking::Client, redirect::Policy, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{env, error::Error, io, process::ExitCode, time::Duration};
use uuid::Uuid;

mod audit;
#[cfg(windows)]
mod backup;
mod canary;
mod eventlog;
mod file_detection;
mod health;
mod interfaces;
mod network;
mod process_inventory;
mod protection;
mod removable;
mod scan;
#[cfg(windows)]
mod service;
mod spool;

#[derive(Serialize)]
struct Enrollment<'a> {
    installation_id: &'a str,
    hostname: &'a str,
    token: &'a str,
}

#[derive(Deserialize, Serialize)]
struct Enrolled {
    endpoint_id: String,
    credential: String,
}

#[derive(Default, Serialize)]
struct Heartbeat<'a> {
    agent_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_log_summary: Option<eventlog::EventLogSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_health: Option<health::MachineHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_audit: Option<audit::MachineAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_scan: Option<&'a file_detection::ScanSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protection: Option<protection::ProtectionStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_activity: Option<&'a audit::UsbActivity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_timeline: Option<Vec<audit::AuditSource>>,
}

fn server_url(value: &str) -> Result<Url, Box<dyn Error>> {
    let server = Url::parse(value)?;
    let loopback = matches!(server.host_str(), Some("127.0.0.1" | "[::1]"));
    if !(server.scheme() == "https" || (server.scheme() == "http" && loopback))
        || server.host_str().is_none()
        || !server.username().is_empty()
        || server.password().is_some()
        || server.query().is_some()
        || server.fragment().is_some()
        || server.path() != "/"
    {
        return Err(
            "use an HTTPS management server origin (HTTP is limited to local testing)".into(),
        );
    }
    Ok(server)
}

fn agent_client() -> Result<Client, Box<dyn Error>> {
    Ok(Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?)
}

fn parse_seed_link(input: &str) -> Result<(Url, String), Box<dyn Error>> {
    let mut link = Url::parse(input).map_err(|_| "invalid enrollment seed link")?;
    if link.path() != "/enroll-device" {
        return Err("invalid enrollment seed link path".into());
    }
    let seed = link
        .fragment()
        .ok_or("enrollment seed link is incomplete")?;
    if !(32..=256).contains(&seed.len())
        || !seed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("invalid enrollment seed link".into());
    }
    let seed = seed.to_owned();
    link.set_fragment(None);
    link.set_path("/");
    Ok((server_url(link.as_str())?, seed))
}

fn enrollment_input() -> Result<(Url, String), Box<dyn Error>> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let input = input.trim();
    if input.contains("://") {
        let (server, seed) = parse_seed_link(input)?;
        if let Ok(expected) = env::var("ESP_SERVER_URL") {
            if server != server_url(&expected)? {
                return Err("enrollment link does not match ESP_SERVER_URL".into());
            }
        }
        return Ok((server, seed));
    }
    if !(32..=256).contains(&input.len()) {
        return Err("provide the enrollment seed link on standard input".into());
    }
    Ok((server_url(&env::var("ESP_SERVER_URL")?)?, input.to_owned()))
}

fn enroll(client: &Client, server: &Url, seed: &str) -> Result<Enrolled, Box<dyn Error>> {
    let installation_id =
        env::var("ESP_INSTALLATION_ID").unwrap_or_else(|_| Uuid::new_v4().to_string());
    Uuid::parse_str(&installation_id)?;
    let hostname = env::var("COMPUTERNAME")?;
    let enrolled = client
        .post(server.join("/api/v1/agent/enroll")?)
        .json(&Enrollment {
            installation_id: &installation_id,
            hostname: &hostname,
            token: seed,
        })
        .send()?;
    if enrolled.status() != StatusCode::CREATED {
        return Err(format!("enrollment rejected: {}", enrolled.status()).into());
    }
    Ok(enrolled.json()?)
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    #[cfg(windows)]
    if let Some(action) = command.as_deref().and_then(std::ffi::OsStr::to_str) {
        if matches!(action, "--backup-file" | "--restore-file") {
            let usage = "usage: --backup-file <source> <new archive> or --restore-file <archive> <new output>";
            let source = args.next().ok_or(usage)?;
            let destination = args.next().ok_or(usage)?;
            if args.next().is_some() {
                return Err(usage.into());
            }
            let (source, destination) = (
                std::path::Path::new(&source),
                std::path::Path::new(&destination),
            );
            if action == "--backup-file" {
                backup::create(source, destination)?;
            } else {
                backup::restore(source, destination)?;
            }
            return Ok(());
        }
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--scan-config-now")) {
        let usage = "usage: --scan-config-now <scan-config.json>";
        let config = args.next().ok_or(usage)?;
        if args.next().is_some() {
            return Err(usage.into());
        }
        let summary = file_detection::scan_config_now(std::path::Path::new(&config))?;
        println!("{}", serde_json::to_string(&summary)?);
        return Ok(());
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--protection-status")) {
        if args.next().is_some() {
            return Err("usage: --protection-status".into());
        }
        println!("{}", serde_json::to_string(&protection::collect())?);
        return Ok(());
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--detect-file")) {
        let usage = "usage: --detect-file <file> [yara-directory]";
        let target = args.next().ok_or(usage)?;
        let rules = args.next();
        if args.next().is_some() {
            return Err(usage.into());
        }
        let report = file_detection::scan(
            std::path::Path::new(&target),
            rules.as_deref().map(std::path::Path::new),
        )?;
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--scan-file")) {
        let manifest = args
            .next()
            .ok_or("usage: --scan-file <manifest.json> <file>")?;
        let target = args
            .next()
            .ok_or("usage: --scan-file <manifest.json> <file>")?;
        if args.next().is_some() {
            return Err("usage: --scan-file <manifest.json> <file>".into());
        }
        let report = scan::scan_file(
            std::path::Path::new(&manifest),
            std::path::Path::new(&target),
        )?;
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    #[cfg(windows)]
    match env::args().nth(1).as_deref() {
        Some("--service") => return service::dispatch(),
        Some("--register-service") => return service::register(),
        Some("--remove-service") => return service::remove(),
        Some("--provision-service") => return service::provision(),
        Some("--start-service") => return service::start(),
        Some("--prepare-spool") => return service::prepare_spool(),
        Some("--upgrade-service") => {
            let target = env::args_os()
                .nth(2)
                .ok_or("missing installed agent path")?;
            return service::upgrade(std::path::Path::new(&target));
        }
        _ => {}
    }
    if env::args().any(|arg| arg == "--check-local") {
        let sockets = network::collect()?;
        let logs = eventlog::collect()?;
        let machine = health::collect()?;
        println!("Windows socket samples: {}", sockets.len());
        println!(
            "Windows critical/error events, last five minutes: System={}, Application={}",
            logs.system_critical_errors, logs.application_critical_errors
        );
        println!(
            "Windows uptime: {} s; memory: {} bytes; logical processors: {}",
            machine.uptime_seconds, machine.memory_total_bytes, machine.logical_processors
        );
        return Ok(());
    }
    let (server, seed) = enrollment_input()?;
    let client = agent_client()?;
    let enrolled = enroll(&client, &server, &seed)?;
    let heartbeat = client
        .post(server.join("/api/v1/agent/heartbeat")?)
        .bearer_auth(&enrolled.credential)
        .json(&Heartbeat {
            agent_version: env!("CARGO_PKG_VERSION"),
            event_log_summary: None,
            machine_health: None,
            machine_audit: None,
            file_scan: None,
            protection: None,
            usb_activity: None,
            event_timeline: None,
        })
        .send()?;
    if heartbeat.status() != StatusCode::NO_CONTENT {
        return Err(format!("heartbeat rejected: {}", heartbeat.status()).into());
    }
    println!(
        "Enrollment and heartbeat accepted for {}",
        enrolled.endpoint_id
    );
    if env::args().any(|arg| arg == "--monitor-network") {
        println!("Sending authorized Windows socket snapshots to the configured server. Press Ctrl+C to stop.");
        let path = env::var_os("ESP_EVENT_SPOOL").map(std::path::PathBuf::from);
        let queue = spool::Spool::open(path.as_deref())?;
        let config = env::var_os("ESP_SCAN_CONFIG").map(std::path::PathBuf::from);
        monitor(&client, &server, &enrolled, queue, config, |duration| {
            std::thread::sleep(duration);
            false
        })?;
    }
    Ok(())
}

fn monitor(
    client: &Client,
    server: &Url,
    enrolled: &Enrolled,
    mut spool: spool::Spool,
    scan_config: Option<std::path::PathBuf>,
    mut stop: impl FnMut(Duration) -> bool,
) -> Result<(), Box<dyn Error>> {
    #[derive(Deserialize)]
    struct BatchAck {
        accepted: Vec<String>,
        conflicts: Vec<String>,
    }
    let observations_url = server.join("/api/v1/agent/network-observations/batch")?;
    let heartbeat_url = server.join("/api/v1/agent/heartbeat")?;
    let mut delay = 60;
    let mut network_enabled = spool.network_enabled()?;
    let unix_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    };
    let mut scans =
        file_detection::ScanSchedule::new(scan_config, spool.scan_startup_delay(unix_now())?);
    let mut pending_scan = spool.pending_scan()?;
    let mut usb = audit::UsbActivity::default();
    usb.poll();
    let mut usb_pending = false;
    let mut usb_retry_at = std::time::Instant::now();
    let mut next_timeline = std::time::Instant::now();
    while !stop(Duration::ZERO) {
        scans.poll_removable();
        if let Some((summary, interval)) = scans.poll() {
            spool.save_scan(&summary, unix_now(), interval)?;
            pending_scan = Some(summary);
        }
        let mut machine_audit = audit::collect();
        if let Some(audit) = &mut machine_audit {
            if let Err(error) = spool.track_software(audit) {
                eprintln!("Software history unavailable: {error}");
            }
        }
        let body = Heartbeat {
            agent_version: env!("CARGO_PKG_VERSION"),
            event_log_summary: eventlog::collect().ok(),
            machine_health: health::collect().ok(),
            machine_audit,
            file_scan: pending_scan.as_ref(),
            protection: protection::collect(),
            usb_activity: usb_pending.then_some(&usb),
            event_timeline: None,
        };
        let mut delivered = false;
        let heartbeat = client
            .post(heartbeat_url.clone())
            .bearer_auth(&enrolled.credential)
            .json(&body)
            .send();
        let online = match heartbeat {
            Ok(response) if response.status() == StatusCode::NO_CONTENT => {
                usb_pending = false;
                scans.set_central_interval(
                    response
                        .headers()
                        .get("x-esp-scan-interval-minutes")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse().ok()),
                );
                if let Some(summary) = pending_scan.take() {
                    spool.acknowledge_scan(&summary)?;
                }
                let policy = match response
                    .headers()
                    .get("x-esp-network-telemetry")
                    .map(|header| header.as_bytes())
                {
                    Some(b"enabled") => true,
                    Some(b"paused") => false,
                    _ => network_enabled,
                };
                if policy != network_enabled {
                    spool.set_network_enabled(policy)?;
                    network_enabled = policy;
                }
                true
            }
            Ok(response) if response.status() == StatusCode::UNAUTHORIZED => {
                return Err("device credential rejected; monitoring stopped".into())
            }
            _ => false,
        };
        if network_enabled {
            match network::collect() {
                Ok(items) => {
                    let skipped = spool.enqueue(items)?;
                    if skipped > 0 {
                        eprintln!("Network spool is full; skipped {skipped} new observations");
                    }
                }
                Err(error) => eprintln!("Snapshot unavailable: {error}"),
            }
        }
        if online {
            if network_enabled {
                if stop(Duration::ZERO) {
                    return Ok(());
                }
                for _ in 0..2 {
                    if stop(Duration::ZERO) {
                        return Ok(());
                    }
                    let batch = spool.pending()?;
                    if batch.is_empty() {
                        delivered = true;
                        break;
                    }
                    delivered = false;
                    let payload: Vec<_> = batch.iter().map(|(_, value)| value).collect();
                    match client
                        .post(observations_url.clone())
                        .bearer_auth(&enrolled.credential)
                        .json(&payload)
                        .send()
                    {
                        Ok(response) if response.status() == StatusCode::OK => {
                            if let Ok(ack) = response.json::<BatchAck>() {
                                match spool.acknowledge(&batch, &ack.accepted, &ack.conflicts) {
                                    Ok(()) => {
                                        delivered = true;
                                        if !ack.conflicts.is_empty() {
                                            eprintln!(
                                                "Server rejected {} conflicting observations",
                                                ack.conflicts.len()
                                            );
                                        }
                                    }
                                    Err(error) => {
                                        eprintln!("Batch acknowledgment not applied: {error}")
                                    }
                                }
                            }
                        }
                        Ok(response) if response.status() == StatusCode::UNAUTHORIZED => {
                            return Err("device credential rejected; monitoring stopped".into())
                        }
                        _ => {}
                    }
                    if !delivered {
                        break;
                    }
                }
            } else {
                delivered = true;
            }
        }
        if delivered {
            delay = 60;
        } else {
            eprintln!("Upload not fully acknowledged; pending observations retained");
        }
        let next_heartbeat = std::time::Instant::now() + Duration::from_secs(delay);
        while let Some(remaining) = next_heartbeat.checked_duration_since(std::time::Instant::now())
        {
            if stop(remaining.min(Duration::from_secs(3))) {
                return Ok(());
            }
            usb_pending |= usb.poll();
            scans.poll_removable();
            let now = std::time::Instant::now();
            let timeline = if now >= next_timeline {
                next_timeline = now + Duration::from_secs(12);
                audit::timeline()
            } else {
                None
            };
            let send_usb = usb_pending && now >= usb_retry_at;
            if send_usb || timeline.is_some() {
                let response = client
                    .post(heartbeat_url.clone())
                    .bearer_auth(&enrolled.credential)
                    .json(&Heartbeat {
                        agent_version: env!("CARGO_PKG_VERSION"),
                        usb_activity: send_usb.then_some(&usb),
                        event_timeline: timeline,
                        ..Heartbeat::default()
                    })
                    .send();
                match response {
                    Ok(response) if response.status() == StatusCode::NO_CONTENT => {
                        if send_usb {
                            usb_pending = false;
                        }
                    }
                    Ok(response) if response.status() == StatusCode::UNAUTHORIZED => {
                        return Err("device credential rejected; monitoring stopped".into())
                    }
                    _ => usb_retry_at = std::time::Instant::now() + Duration::from_secs(15),
                }
            }
        }
        if !delivered {
            delay = (delay * 2).min(300);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ESP agent: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod enrollment_tests {
    use super::parse_seed_link;

    #[test]
    fn seed_link_keeps_the_secret_out_of_the_server_url() {
        let seed = "abcdefghijklmnopqrstuvwxyz0123456789-_";
        let (server, parsed) =
            parse_seed_link(&format!("https://esp.example/enroll-device#{seed}")).unwrap();
        assert_eq!(server.as_str(), "https://esp.example/");
        assert_eq!(parsed, seed);
        for url in [
            "http://esp.example/enroll-device",
            "https://user@esp.example/enroll-device",
            "https://esp.example/enroll-device?secret=1",
            "https://esp.example/other",
        ] {
            assert!(parse_seed_link(&format!("{url}#{seed}")).is_err());
        }
    }
}
