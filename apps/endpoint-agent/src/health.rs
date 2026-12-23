use serde::Serialize;

#[derive(Serialize)]
pub struct MachineHealth {
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    pub uptime_seconds: u64,
    pub logical_processors: usize,
}

#[cfg(windows)]
pub fn collect() -> std::io::Result<MachineHealth> {
    use std::{io, mem::size_of, thread::available_parallelism};
    use windows_sys::Win32::System::SystemInformation::{
        GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    };
    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // The native structure is initialized, and its length is set as required.
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(MachineHealth {
        memory_total_bytes: memory.ullTotalPhys,
        memory_available_bytes: memory.ullAvailPhys,
        uptime_seconds: unsafe { GetTickCount64() } / 1_000,
        logical_processors: available_parallelism()?.get(),
    })
}

#[cfg(not(windows))]
pub fn collect() -> std::io::Result<MachineHealth> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows health collector required",
    ))
}
