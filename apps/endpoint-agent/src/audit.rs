use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Software {
    name: String,
    version: String,
}

#[derive(Deserialize, Serialize)]
pub struct SoftwareChange {
    pub action: String,
    pub software: Software,
    pub observed_at: u64,
}

#[derive(Serialize)]
pub struct AuditSource {
    source: &'static str,
    state: &'static str,
    count: Option<u32>,
    recent: Vec<crate::eventlog::AuditEvent>,
}

#[derive(Serialize)]
pub struct MachineAudit {
    pub software: Option<Vec<Software>>,
    pub software_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_inventory: Option<crate::process_inventory::ProcessInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_changes: Option<Vec<SoftwareChange>>,
    keyboard_devices: Option<u32>,
    usb_device_nodes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_interfaces: Option<crate::interfaces::InterfaceSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_activity: Option<AuditSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected_folder_activity: Option<AuditSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canary: Option<crate::canary::CanaryStatus>,
    sources: Vec<AuditSource>,
}

#[cfg(test)]
#[test]
fn software_history_keeps_baseline_and_ignores_partial_samples(
) -> Result<(), Box<dyn std::error::Error>> {
    let spool = crate::spool::Spool::open(None)?;
    let mut audit = MachineAudit {
        software: Some(vec![Software {
            name: "Fixture".to_owned(),
            version: "1".to_owned(),
        }]),
        software_truncated: false,
        process_inventory: None,
        software_changes: None,
        keyboard_devices: None,
        usb_device_nodes: None,
        network_interfaces: None,
        process_activity: None,
        protected_folder_activity: None,
        canary: None,
        sources: Vec::new(),
    };
    spool.track_software(&mut audit)?;
    assert!(audit.software_changes.as_ref().unwrap().is_empty());
    audit.software = Some(Vec::new());
    audit.software_truncated = true;
    spool.track_software(&mut audit)?;
    assert!(audit.software_changes.as_ref().unwrap().is_empty());
    audit.software_truncated = false;
    spool.track_software(&mut audit)?;
    let history = audit.software_changes.as_ref().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].action, "uninstalled");
    assert_eq!(history[0].software.name, "Fixture");
    Ok(())
}

#[cfg(windows)]
mod native {
    use super::{AuditSource, MachineAudit, Software};
    use crate::eventlog;
    use std::{collections::BTreeSet, mem::size_of, ptr::null_mut};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_GETIDLIST_FILTER_ENUMERATOR,
        CM_GETIDLIST_FILTER_PRESENT, CR_BUFFER_SMALL, CR_SUCCESS,
    };
    use windows_sys::Win32::UI::Input::{
        GetRawInputDeviceList, RAWINPUTDEVICELIST, RIM_TYPEKEYBOARD,
    };
    use winreg::{
        enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
        RegKey,
    };

    const WINDOW_MS: u32 = 3_600_000;
    const SOFTWARE_LIMIT: usize = 256;

    // Only Windows System fields are used. No payload, script, file path, or user name is rendered.
    const SOURCES: &[(&str, &str, &str)] = &[
        ("kernel", "System", "Provider[@Name='Microsoft-Windows-Kernel-Power' or @Name='Microsoft-Windows-Kernel-Boot' or @Name='Microsoft-Windows-Kernel-General']"),
        ("terminal", "Windows PowerShell", "EventID=400 or EventID=403"),
        ("usb", "Microsoft-Windows-USB-USBHUB3/Operational", "EventID >= 0"),
        ("file_shares", "Security", "EventID=5145"),
        ("install", "Application", "Provider[@Name='MsiInstaller'] and EventID=11707"),
        ("remove", "Application", "Provider[@Name='MsiInstaller'] and EventID=11724"),
        ("applocker", "Microsoft-Windows-AppLocker/EXE and DLL", "EventID=8004"),
        ("code_integrity", "Microsoft-Windows-CodeIntegrity/Operational", "EventID=3077"),
    ];

    fn source(name: &'static str, channel: &str, predicate: &str) -> AuditSource {
        let query = format!(
            "*[System[({predicate}) and TimeCreated[timediff(@SystemTime) <= {WINDOW_MS}]]]"
        );
        let answer = match eventlog::enabled(channel) {
            Ok(false) => {
                return AuditSource {
                    source: name,
                    state: "disabled",
                    count: None,
                    recent: Vec::new(),
                }
            }
            Ok(true) => eventlog::audit(channel, &query),
            // A Security channel reader need not have access to its configuration.
            // Let the event query itself enforce the service's read permission.
            Err(error) if channel == "Security" && error.raw_os_error() == Some(5) => {
                eventlog::audit(channel, &query)
            }
            Err(error) => Err(error),
        };
        let (state, count, recent) = match answer {
            Ok((count, recent)) => ("available", Some(count), recent),
            Err(error) if error.raw_os_error() == Some(5) => ("access_denied", None, Vec::new()),
            Err(error) if error.raw_os_error() == Some(15007) => ("missing", None, Vec::new()),
            Err(_) => ("unavailable", None, Vec::new()),
        };
        AuditSource {
            source: name,
            state,
            count,
            recent,
        }
    }

    fn clean(value: String, length: usize) -> String {
        value
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(length)
            .collect()
    }

    fn software() -> (Option<Vec<Software>>, bool) {
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut entries = BTreeSet::new();
        let (mut available, mut truncated) = (false, false);
        for access in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(key) = root.open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | access,
            ) else {
                truncated = true;
                continue;
            };
            available = true;
            for (index, name) in key.enum_keys().enumerate() {
                if index >= 4096 {
                    truncated = true;
                    break;
                }
                let Ok(name) = name else {
                    truncated = true;
                    continue;
                };
                let Ok(program) = key.open_subkey_with_flags(name, KEY_READ | access) else {
                    truncated = true;
                    continue;
                };
                let Ok(name) = program.get_value::<String, _>("DisplayName") else {
                    continue;
                };
                let name = clean(name, 160);
                if name.is_empty() {
                    continue;
                }
                let version = clean(
                    program
                        .get_value::<String, _>("DisplayVersion")
                        .unwrap_or_default(),
                    64,
                );
                entries.insert((name, version));
            }
        }
        truncated |= entries.len() > SOFTWARE_LIMIT;
        (
            available.then(|| {
                entries
                    .into_iter()
                    .take(SOFTWARE_LIMIT)
                    .map(|(name, version)| Software { name, version })
                    .collect()
            }),
            truncated,
        )
    }

    fn keyboard_devices() -> Option<u32> {
        let element_size = size_of::<RAWINPUTDEVICELIST>() as u32;
        for _ in 0..3 {
            let mut capacity = 0;
            if unsafe { GetRawInputDeviceList(null_mut(), &mut capacity, element_size) } == u32::MAX
                || capacity > 2048
            {
                return None;
            }
            if capacity == 0 {
                return Some(0);
            }
            let mut devices: Vec<RAWINPUTDEVICELIST> =
                vec![unsafe { std::mem::zeroed() }; capacity as usize];
            let written =
                unsafe { GetRawInputDeviceList(devices.as_mut_ptr(), &mut capacity, element_size) };
            if written != u32::MAX && written as usize <= devices.len() {
                return Some(
                    devices[..written as usize]
                        .iter()
                        .filter(|device| device.dwType == RIM_TYPEKEYBOARD)
                        .count() as u32,
                );
            }
        }
        None
    }

    pub fn usb_ids() -> Option<std::collections::BTreeSet<Vec<u16>>> {
        let usb = [b'U' as u16, b'S' as u16, b'B' as u16, 0];
        let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
        for _ in 0..3 {
            let mut required = 0;
            // The filter is a terminated device enumerator name, not an instance identity.
            if unsafe { CM_Get_Device_ID_List_SizeW(&mut required, usb.as_ptr(), flags) }
                != CR_SUCCESS
                || !(1..=262_144).contains(&required)
            {
                return None;
            }
            let mut buffer = vec![0u16; required as usize];
            let result = unsafe {
                CM_Get_Device_ID_ListW(usb.as_ptr(), buffer.as_mut_ptr(), required, flags)
            };
            if result == CR_SUCCESS {
                return Some(
                    buffer
                        .split(|unit| *unit == 0)
                        .take_while(|id| !id.is_empty())
                        .map(<[u16]>::to_vec)
                        .collect(),
                );
            }
            if result != CR_BUFFER_SMALL {
                return None;
            }
        }
        None
    }

    pub fn collect() -> MachineAudit {
        let (software, software_truncated) = software();
        MachineAudit {
            software,
            software_truncated,
            process_inventory: crate::process_inventory::collect().ok(),
            software_changes: None,
            keyboard_devices: keyboard_devices(),
            usb_device_nodes: usb_ids().map(|ids| ids.len() as u32),
            network_interfaces: crate::interfaces::collect().ok(),
            process_activity: Some(source("process_lifecycle", "Security",
                "Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4688 or EventID=4689)")),
            protected_folder_activity: Some(source(
                "controlled_folder_access",
                "Microsoft-Windows-Windows Defender/Operational",
                "EventID=1123 or EventID=1124 or EventID=1127 or EventID=1128",
            )),
            canary: crate::canary::collect(),
            sources: timeline(),
        }
    }

    pub fn timeline() -> Vec<AuditSource> {
        SOURCES
            .iter()
            .map(|&(name, channel, predicate)| source(name, channel, predicate))
            .collect()
    }

    #[cfg(test)]
    #[test]
    fn reads_bounded_windows_sources_without_input_or_payload_capture() {
        let audit = collect();
        assert_eq!(audit.sources.len(), 8);
        assert!(audit
            .software
            .as_ref()
            .is_none_or(|apps| apps.len() <= SOFTWARE_LIMIT));
        assert!(audit
            .sources
            .iter()
            .all(|source| source.count.is_none_or(|count| count <= 100)));
        assert!(audit
            .sources
            .iter()
            .any(|source| source.state == "available"));
    }
}

#[derive(Serialize)]
pub struct UsbChange {
    observed_at: u64,
    connected: usize,
    disconnected: usize,
}

#[derive(Default, Serialize)]
pub struct UsbActivity {
    #[serde(skip)]
    previous: Option<std::collections::BTreeSet<Vec<u16>>>,
    recent: std::collections::VecDeque<UsbChange>,
}

impl UsbActivity {
    pub fn poll(&mut self) -> bool {
        #[cfg(windows)]
        if let Some(current) = native::usb_ids() {
            return self.observe(current);
        }
        false
    }

    fn observe(&mut self, current: std::collections::BTreeSet<Vec<u16>>) -> bool {
        let counts = self.previous.as_ref().map(|previous| {
            (
                current.difference(previous).count(),
                previous.difference(&current).count(),
            )
        });
        self.previous = Some(current);
        let Some((connected, disconnected)) = counts else {
            return false;
        };
        if connected == 0 && disconnected == 0 {
            return false;
        }
        if self.recent.len() == 32 {
            self.recent.pop_front();
        }
        self.recent.push_back(UsbChange {
            observed_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            connected,
            disconnected,
        });
        true
    }
}

#[cfg(test)]
#[test]
fn usb_activity_detects_same_count_replacement_without_serializing_ids() {
    let mut activity = UsbActivity::default();
    assert!(!activity.observe([vec![1, 2, 3]].into_iter().collect()));
    assert!(!activity.observe([vec![1, 2, 3]].into_iter().collect()));
    assert!(activity.observe([vec![4, 5, 6]].into_iter().collect()));
    let payload = serde_json::to_value(activity).unwrap();
    assert!(payload.get("previous").is_none());
    assert_eq!(payload["recent"][0]["connected"], 1);
    assert_eq!(payload["recent"][0]["disconnected"], 1);
}

#[cfg(windows)]
pub fn collect() -> Option<MachineAudit> {
    Some(native::collect())
}

#[cfg(windows)]
pub fn timeline() -> Option<Vec<AuditSource>> {
    Some(native::timeline())
}

#[cfg(not(windows))]
pub fn timeline() -> Option<Vec<AuditSource>> {
    None
}

#[cfg(not(windows))]
pub fn collect() -> Option<MachineAudit> {
    None
}
