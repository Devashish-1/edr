use serde::Serialize;

#[derive(Serialize)]
pub struct ProtectionStatus {
    antivirus: &'static str,
    firewall: &'static str,
}

#[cfg(windows)]
pub fn collect() -> Option<ProtectionStatus> {
    use windows_sys::core::{w, HRESULT};
    use windows_sys::Win32::{
        Foundation::FreeLibrary,
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    };

    type QueryHealth = unsafe extern "system" fn(u32, *mut i32) -> HRESULT;

    const FIREWALL: u32 = 1;
    const ANTIVIRUS: u32 = 4;

    fn health(query: Option<QueryHealth>, provider: u32) -> &'static str {
        let Some(query) = query else {
            return "unavailable";
        };
        let mut result = -1;
        // S_FALSE also sets the output to POOR when Security Center is stopped.
        if unsafe { query(provider, &mut result) } != 0 {
            return "unavailable";
        }
        match result {
            0 => "healthy",
            1 => "not_monitored",
            2 => "needs_attention",
            3 => "snoozed",
            _ => "unavailable",
        }
    }

    // Windows Server may not ship the Security Center DLL. Resolve it from System32
    // only so its absence never prevents the agent process from launching.
    let library = unsafe {
        LoadLibraryExW(
            w!("wscapi.dll"),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    let query = if library.is_null() {
        None
    } else {
        unsafe { GetProcAddress(library, c"WscGetSecurityProviderHealth".as_ptr().cast()) }.map(
            |address| unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryHealth>(address)
            },
        )
    };
    let status = ProtectionStatus {
        antivirus: health(query, ANTIVIRUS),
        firewall: health(query, FIREWALL),
    };
    if !library.is_null() {
        unsafe { FreeLibrary(library) };
    }
    Some(status)
}

#[cfg(not(windows))]
pub fn collect() -> Option<ProtectionStatus> {
    None
}
