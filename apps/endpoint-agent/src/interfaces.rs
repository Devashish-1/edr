use serde::Serialize;

#[derive(Serialize)]
pub struct InterfaceSnapshot {
    interfaces: Vec<Interface>,
    truncated: bool,
}

#[derive(Serialize)]
struct Interface {
    index: u32,
    alias: String,
    status: &'static str,
    mtu: u32,
    // Decimal strings preserve Windows' 64-bit counters in the web console.
    received_bytes: String,
    sent_bytes: String,
}

#[cfg(windows)]
pub fn collect() -> std::io::Result<InterfaceSnapshot> {
    use std::{io, mem::offset_of, ptr};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2},
        NetworkManagement::Ndis::{IfOperStatusDown, IfOperStatusUp},
    };

    const LIMIT: usize = 64;

    struct Table(*mut MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // The allocation is owned by GetIfTable2, not the Rust allocator.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }

    let mut raw = ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut raw) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if raw.is_null() {
        return Err(io::Error::other(
            "Windows did not return an interface table",
        ));
    }
    let table = Table(raw);
    // The API returns NumEntries rows; use the SDK offset for the flexible array.
    let count = unsafe { ptr::addr_of!((*table.0).NumEntries).read() as usize };
    let rows = unsafe {
        table
            .0
            .cast::<u8>()
            .add(offset_of!(MIB_IF_TABLE2, Table))
            .cast::<MIB_IF_ROW2>()
    };

    let interfaces = (0..count.min(LIMIT))
        .map(|index| {
            let row = unsafe { &*rows.add(index) };
            let alias_length = row
                .Alias
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(row.Alias.len());
            let status = if row.OperStatus == IfOperStatusUp {
                "up"
            } else if row.OperStatus == IfOperStatusDown {
                "down"
            } else {
                "other"
            };
            Interface {
                index: row.InterfaceIndex,
                alias: String::from_utf16_lossy(&row.Alias[..alias_length]),
                status,
                mtu: row.Mtu,
                received_bytes: row.InOctets.to_string(),
                sent_bytes: row.OutOctets.to_string(),
            }
        })
        .collect();
    Ok(InterfaceSnapshot {
        interfaces,
        truncated: count > LIMIT,
    })
}

#[cfg(all(windows, test))]
#[test]
fn reads_real_windows_interfaces_without_capturing_packets() {
    let snapshot = collect().unwrap();
    assert!(!snapshot.interfaces.is_empty());
    assert!(snapshot.interfaces.len() <= 64);
    for interface in snapshot.interfaces {
        assert!(interface.received_bytes.parse::<u64>().is_ok());
        assert!(interface.sent_bytes.parse::<u64>().is_ok());
    }
}
