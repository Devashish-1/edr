use serde::Serialize;

#[derive(Serialize)]
pub struct Observation {
    pub(crate) observation_id: String,
    observed_at: u64,
    observation_source: &'static str,
    transport: &'static str,
    local_address: String,
    local_port: u16,
    remote_address: Option<String>,
    remote_port: Option<u16>,
    process_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_started_at: Option<f64>,
}

#[cfg(windows)]
mod native {
    use super::Observation;
    use std::{
        collections::HashMap,
        ffi::c_void,
        io,
        mem::{offset_of, size_of},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        time::{SystemTime, UNIX_EPOCH},
    };
    use uuid::Uuid;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, NO_ERROR},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    const MAX_TABLE_BYTES: u32 = 4 * 1024 * 1024;
    const ROWS_PER_TABLE: usize = 8;

    struct Table {
        storage: Vec<u32>,
        bytes: usize,
    }

    impl Table {
        fn rows<T: Copy>(&self, offset: usize) -> io::Result<&[T]> {
            let count = self.storage[0] as usize;
            if offset < size_of::<u32>()
                || count > self.bytes.saturating_sub(offset) / size_of::<T>()
                || (count != 0 && offset > self.bytes)
            {
                return Err(io::Error::other(
                    "Windows returned a truncated socket table",
                ));
            }
            if count == 0 {
                return Ok(&[]);
            }
            // The four Windows OWNER_PID row types contain only integer fields,
            // have alignment <= u32, and use the SDK-derived table offset.
            let rows = unsafe { self.storage.as_ptr().cast::<u8>().add(offset).cast::<T>() };
            if !rows.is_aligned() {
                return Err(io::Error::other("Windows socket rows are not aligned"));
            }
            // The extent was checked above and the u32 allocation is initialized.
            Ok(unsafe { std::slice::from_raw_parts(rows, count.min(ROWS_PER_TABLE)) })
        }
    }

    fn read_table(query: impl Fn(*mut c_void, &mut u32) -> u32) -> io::Result<Table> {
        let mut required = 0;
        let result = query(std::ptr::null_mut(), &mut required);
        if result != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        for _ in 0..4 {
            if !(4..=MAX_TABLE_BYTES).contains(&required) {
                return Err(io::Error::other(
                    "Windows socket table exceeds the collection limit",
                ));
            }
            let mut storage = vec![0u32; (required as usize).div_ceil(size_of::<u32>())];
            let mut bytes = required;
            let result = query(storage.as_mut_ptr().cast(), &mut bytes);
            if result == NO_ERROR {
                if !(4..=required).contains(&bytes) {
                    return Err(io::Error::other(
                        "Windows returned an invalid socket table size",
                    ));
                }
                return Ok(Table {
                    storage,
                    bytes: bytes as usize,
                });
            }
            if result != ERROR_INSUFFICIENT_BUFFER {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            required = bytes;
        }
        Err(io::Error::other(
            "Windows socket table changed during collection",
        ))
    }

    fn tcp(family: u16) -> io::Result<Table> {
        read_table(|buffer, length| {
            // Windows writes at most the supplied byte length into the allocated buffer.
            unsafe {
                GetExtendedTcpTable(
                    buffer,
                    length,
                    0,
                    u32::from(family),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        })
    }

    fn udp(family: u16) -> io::Result<Table> {
        read_table(|buffer, length| {
            // Same buffer contract as GetExtendedTcpTable.
            unsafe {
                GetExtendedUdpTable(buffer, length, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0)
            }
        })
    }

    fn v4(address: u32, port: u32) -> SocketAddr {
        SocketAddr::new(
            Ipv4Addr::from(address.to_ne_bytes()).into(),
            u16::from_be(port as u16),
        )
    }

    fn v6(address: [u8; 16], port: u32) -> SocketAddr {
        SocketAddr::new(Ipv6Addr::from(address).into(), u16::from_be(port as u16))
    }

    pub(crate) fn process_creation_seconds(pid: u32) -> Option<f64> {
        const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
        // The handle grants query-only access; protected/exited processes may be unavailable.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let mut times = [FILETIME::default(); 4];
        let [creation, exit, kernel, user] = &mut times;
        let ok = unsafe {
            let ok = GetProcessTimes(process, creation, exit, kernel, user);
            CloseHandle(process);
            ok != 0
        };
        let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        let elapsed = ticks.checked_sub(UNIX_EPOCH_TICKS)?;
        ok.then_some(elapsed as f64 / 10_000_000.0)
    }

    fn observation(
        observed_at: u64,
        transport: &'static str,
        local: SocketAddr,
        remote: Option<SocketAddr>,
        process_id: u32,
    ) -> Observation {
        let remote = remote.filter(|addr| !addr.ip().is_unspecified() || addr.port() != 0);
        Observation {
            observation_id: Uuid::new_v4().to_string(),
            observed_at,
            observation_source: "socket_snapshot",
            transport,
            local_address: local.ip().to_string(),
            local_port: local.port(),
            remote_address: remote.map(|addr| addr.ip().to_string()),
            remote_port: remote.map(|addr| addr.port()),
            process_id,
            process_started_at: None,
        }
    }

    pub fn collect() -> io::Result<Vec<Observation>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let mut observations = Vec::with_capacity(32);
        for row in
            tcp(AF_INET)?.rows::<MIB_TCPROW_OWNER_PID>(offset_of!(MIB_TCPTABLE_OWNER_PID, table))?
        {
            let remote = (row.dwState != MIB_TCP_STATE_LISTEN as u32)
                .then(|| v4(row.dwRemoteAddr, row.dwRemotePort));
            observations.push(observation(
                now,
                "tcp",
                v4(row.dwLocalAddr, row.dwLocalPort),
                remote,
                row.dwOwningPid,
            ));
        }
        for row in tcp(AF_INET6)?
            .rows::<MIB_TCP6ROW_OWNER_PID>(offset_of!(MIB_TCP6TABLE_OWNER_PID, table))?
        {
            let remote = (row.dwState != MIB_TCP_STATE_LISTEN as u32)
                .then(|| v6(row.ucRemoteAddr, row.dwRemotePort));
            observations.push(observation(
                now,
                "tcp",
                v6(row.ucLocalAddr, row.dwLocalPort),
                remote,
                row.dwOwningPid,
            ));
        }
        for row in
            udp(AF_INET)?.rows::<MIB_UDPROW_OWNER_PID>(offset_of!(MIB_UDPTABLE_OWNER_PID, table))?
        {
            observations.push(observation(
                now,
                "udp",
                v4(row.dwLocalAddr, row.dwLocalPort),
                None,
                row.dwOwningPid,
            ));
        }
        for row in udp(AF_INET6)?
            .rows::<MIB_UDP6ROW_OWNER_PID>(offset_of!(MIB_UDP6TABLE_OWNER_PID, table))?
        {
            observations.push(observation(
                now,
                "udp",
                v6(row.ucLocalAddr, row.dwLocalPort),
                None,
                row.dwOwningPid,
            ));
        }
        // Do not attach a process created after collection began: the PID
        // may have been recycled between the socket snapshot and lookup.
        let mut starts = HashMap::new();
        for row in &mut observations {
            if row.process_id != 0 && row.remote_address.is_some() {
                row.process_started_at = *starts.entry(row.process_id).or_insert_with(|| {
                    process_creation_seconds(row.process_id)
                        .filter(|&started| started <= now as f64)
                });
            }
        }
        Ok(observations)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn converts_windows_network_byte_order() {
            let address = u32::from_ne_bytes([127, 0, 0, 1]);
            assert_eq!(
                v4(address, 443u16.to_be().into()).to_string(),
                "127.0.0.1:443"
            );
        }

        #[test]
        fn queries_real_current_process_creation_time() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs_f64();
            let started = process_creation_seconds(std::process::id()).unwrap();
            assert!((now - 300.0..=now).contains(&started));
            assert!(process_creation_seconds(0).is_none());
        }

        #[test]
        fn reads_live_windows_socket_tables_without_uploading() {
            let observations = collect().unwrap();
            assert!(!observations.is_empty());
            assert!(observations.len() <= 32);
        }
    }
}

#[cfg(windows)]
pub use native::collect;

#[cfg(windows)]
pub(crate) use native::process_creation_seconds;

#[cfg(not(windows))]
pub fn collect() -> std::io::Result<Vec<Observation>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows collector required",
    ))
}
