use serde::Serialize;

#[derive(Serialize)]
pub struct ProtectionStatus {
    antivirus: &'static str,
    firewall: &'static str,
}

#[cfg(windows)]
pub fn collect() -> Option<ProtectionStatus> {
    use windows_sys::core::HRESULT;

    #[link(name = "wscapi.dll", kind = "raw-dylib", modifiers = "+verbatim")]
    extern "system" {
        fn WscGetSecurityProviderHealth(provider: u32, health: *mut i32) -> HRESULT;
    }

    const FIREWALL: u32 = 1;
    const ANTIVIRUS: u32 = 4;

    fn health(provider: u32) -> &'static str {
        let mut result = -1;
        // S_FALSE also sets the output to POOR when Security Center is stopped.
        if unsafe { WscGetSecurityProviderHealth(provider, &mut result) } != 0 {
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

    Some(ProtectionStatus {
        antivirus: health(ANTIVIRUS),
        firewall: health(FIREWALL),
    })
}

#[cfg(not(windows))]
pub fn collect() -> Option<ProtectionStatus> {
    None
}
