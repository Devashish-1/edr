#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::ptr::null;
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentStatus {
    service: &'static str,
    process_id: Option<u32>,
}

#[tauri::command]
fn local_agent_status() -> Result<AgentStatus, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|error| format!("Cannot connect to Windows Service Control Manager: {error}"))?;
    let service = match manager.open_service("ESPAgent", ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1060) => {
            return Ok(AgentStatus {
                service: "Not installed",
                process_id: None,
            });
        }
        Err(error) => return Err(format!("Cannot open ESPAgent for status queries: {error}")),
    };
    let status = service
        .query_status()
        .map_err(|error| format!("Cannot query ESPAgent: {error}"))?;
    let state = match status.current_state {
        ServiceState::Stopped => "Stopped",
        ServiceState::StartPending => "Starting",
        ServiceState::StopPending => "Stopping",
        ServiceState::Running => "Running",
        ServiceState::ContinuePending => "Resuming",
        ServiceState::PausePending => "Pausing",
        ServiceState::Paused => "Paused",
    };
    Ok(AgentStatus {
        service: state,
        process_id: status.process_id.filter(|pid| *pid != 0),
    })
}

#[tauri::command]
fn open_windows_protection(area: &str) -> Result<(), String> {
    let url = match area {
        "antivirus" => "windowsdefender://threat",
        "firewall" => "windowsdefender://network",
        _ => return Err("Unknown Windows Security area.".into()),
    };
    let uri: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            null(),
            uri.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if result <= 32 {
        return Err(format!(
            "Windows Security could not open (system code {result})."
        ));
    }
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--check-local") {
        let result = local_agent_status()
            .and_then(|status| serde_json::to_string(&status).map_err(|error| error.to_string()));
        match result {
            Ok(status) => println!("{status}"),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            local_agent_status,
            open_windows_protection
        ])
        .run(tauri::generate_context!())
        .expect("Could not launch ESP Endpoint");
}
