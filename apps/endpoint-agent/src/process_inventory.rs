use serde::Serialize;

#[derive(Serialize)]
pub struct ProcessInventory {
    pub processes: Vec<Process>,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct Process {
    pid: u32,
    name: String,
    started_at: Option<f64>,
    parent_pid: Option<u32>,
}

#[cfg(windows)]
pub fn collect() -> std::io::Result<ProcessInventory> {
    use std::{
        collections::HashMap,
        io,
        mem::size_of,
        time::{SystemTime, UNIX_EPOCH},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
    };

    const LIMIT: usize = 256;

    struct Snapshot(HANDLE);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            // The handle is valid and owned by this snapshot.
            unsafe { CloseHandle(self.0) };
        }
    }

    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    // Request only the process list, not modules, threads, or memory.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = Snapshot(handle);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut processes = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    loop {
        if more == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(error);
            }
            break;
        }
        if processes.len() == LIMIT {
            break;
        }
        let pid = entry.th32ProcessID;
        let len = entry
            .szExeFile
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(entry.szExeFile.len());
        let executable = String::from_utf16_lossy(&entry.szExeFile[..len]);
        let name = executable.rsplit(['\\', '/']).next().unwrap_or_default();
        if pid != 0 && !name.is_empty() {
            processes.push(Process {
                pid,
                name: name.to_owned(),
                started_at: crate::network::process_creation_seconds(pid)
                    .filter(|&time| time <= cutoff),
                parent_pid: Some(entry.th32ParentProcessID),
            });
        }
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }

    let starts: HashMap<_, _> = processes
        .iter()
        .filter_map(|p| Some((p.pid, p.started_at?)))
        .collect();
    for process in &mut processes {
        process.parent_pid = process.parent_pid.filter(|pid| {
            matches!((starts.get(pid), process.started_at), (Some(&parent), Some(child)) if parent < child)
        });
    }
    processes.sort_unstable_by_key(|p| p.pid);
    Ok(ProcessInventory {
        processes,
        truncated: more != 0,
    })
}

#[cfg(all(windows, test))]
#[test]
fn collects_real_process_snapshot_and_checks_parent_order() {
    let report = collect().unwrap();
    assert!(!report.processes.is_empty());
    assert!(report.processes.len() <= 256);
    if !report.truncated {
        assert!(report.processes.iter().any(|p| p.pid == std::process::id()));
    }
    for process in &report.processes {
        if let Some(parent) = process.parent_pid {
            let parent = report.processes.iter().find(|p| p.pid == parent).unwrap();
            assert!(parent.started_at.unwrap() < process.started_at.unwrap());
        }
    }
}
