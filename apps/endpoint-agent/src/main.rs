use reqwest::{blocking::Client, redirect::Policy, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{env, error::Error, io, process::ExitCode, time::Duration};
use uuid::Uuid;

mod audit;
mod eventlog;
mod health;
mod network;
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

#[derive(Serialize)]
struct Heartbeat {
    agent_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_log_summary: Option<eventlog::EventLogSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_health: Option<health::MachineHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_audit: Option<audit::MachineAudit>,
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

fn enroll(client: &Client, server: &Url) -> Result<Enrolled, Box<dyn Error>> {
    let installation_id =
        env::var("ESP_INSTALLATION_ID").unwrap_or_else(|_| Uuid::new_v4().to_string());
    Uuid::parse_str(&installation_id)?;
    let hostname = env::var("COMPUTERNAME")?;
    let mut token = String::new();
    io::stdin().read_line(&mut token)?;
    if !(32..=256).contains(&token.trim().len()) {
        return Err("provide a valid enrollment token on standard input".into());
    }
    let enrolled = client
        .post(server.join("/api/v1/agent/enroll")?)
        .json(&Enrollment {
            installation_id: &installation_id,
            hostname: &hostname,
            token: token.trim(),
        })
        .send()?;
    if enrolled.status() != StatusCode::CREATED {
        return Err(format!("enrollment rejected: {}", enrolled.status()).into());
    }
    Ok(enrolled.json()?)
}

fn run() -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    match env::args().nth(1).as_deref() {
        Some("--service") => return service::dispatch(),
        Some("--register-service") => return service::register(),
        Some("--remove-service") => return service::remove(),
        Some("--provision-service") => return service::provision(),
        Some("--start-service") => return service::start(),
        Some("--prepare-spool") => return service::prepare_spool(),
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
    let server = server_url(&env::var("ESP_SERVER_URL")?)?;
    let client = agent_client()?;
    let enrolled = enroll(&client, &server)?;
    let heartbeat = client
        .post(server.join("/api/v1/agent/heartbeat")?)
        .bearer_auth(&enrolled.credential)
        .json(&Heartbeat {
            agent_version: env!("CARGO_PKG_VERSION"),
            event_log_summary: None,
            machine_health: None,
            machine_audit: None,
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
        monitor(&client, &server, &enrolled, queue, |duration| {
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
    while !stop(Duration::ZERO) {
        match network::collect() {
            Ok(items) => {
                let skipped = spool.enqueue(items)?;
                if skipped > 0 {
                    eprintln!("Network spool is full; skipped {skipped} new observations");
                }
            }
            Err(error) => eprintln!("Snapshot unavailable: {error}"),
        }
        let body = Heartbeat {
            agent_version: env!("CARGO_PKG_VERSION"),
            event_log_summary: eventlog::collect().ok(),
            machine_health: health::collect().ok(),
            machine_audit: audit::collect(),
        };
        let mut delivered = false;
        match client
            .post(heartbeat_url.clone())
            .bearer_auth(&enrolled.credential)
            .json(&body)
            .send()
        {
            Ok(response) if response.status() == StatusCode::NO_CONTENT => {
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
                                delivered = spool.acknowledge(&batch, &ack.accepted).is_ok()
                                    && ack.conflicts.is_empty()
                                    && ack.accepted.len() == batch.len();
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
            }
            Ok(response) if response.status() == StatusCode::UNAUTHORIZED => {
                return Err("device credential rejected; monitoring stopped".into())
            }
            _ => {}
        }
        if delivered {
            delay = 60;
        } else {
            eprintln!("Upload not fully acknowledged; pending observations retained");
        }
        if stop(Duration::from_secs(delay)) {
            break;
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
