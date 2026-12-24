use serde::Serialize;

#[derive(Serialize)]
pub struct ProtectionStatus {
    antivirus: &'static str,
    firewall: &'static str,
}

#[cfg(windows)]
pub fn collect() -> Option<ProtectionStatus> {
    use windows_sys::Win32::System::SecurityCenter::*;

    fn health(provider: WSC_SECURITY_PROVIDER) -> &'static str {
        let mut result = WSC_SECURITY_PROVIDER_HEALTH_NOTMONITORED;
        // S_FALSE also sets the output to POOR when Security Center is stopped.
        if unsafe { WscGetSecurityProviderHealth(provider as u32, &mut result) } != 0 {
            return "unavailable";
        }
        match result {
            WSC_SECURITY_PROVIDER_HEALTH_GOOD => "healthy",
            WSC_SECURITY_PROVIDER_HEALTH_POOR => "needs_attention",
            WSC_SECURITY_PROVIDER_HEALTH_SNOOZE => "snoozed",
            WSC_SECURITY_PROVIDER_HEALTH_NOTMONITORED => "not_monitored",
            _ => "unavailable",
        }
    }

    Some(ProtectionStatus {
        antivirus: health(WSC_SECURITY_PROVIDER_ANTIVIRUS),
        firewall: health(WSC_SECURITY_PROVIDER_FIREWALL),
    })
}

#[cfg(not(windows))]
pub fn collect() -> Option<ProtectionStatus> {
    None
}
