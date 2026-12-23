use serde::Serialize;

#[derive(Serialize)]
pub struct EventLogSummary {
    pub system_critical_errors: u32,
    pub application_critical_errors: u32,
}

#[cfg(windows)]
mod native {
    use super::EventLogSummary;
    use std::io;
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_NO_MORE_ITEMS},
        System::EventLog::{
            EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EVT_HANDLE,
        },
    };

    const LIMIT: u32 = 100;

    struct Query(EVT_HANDLE);

    impl Drop for Query {
        fn drop(&mut self) {
            // This wrapper owns the handle returned by EvtQuery.
            unsafe { EvtClose(self.0) };
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn count(channel: &str) -> io::Result<u32> {
        let channel = wide(channel);
        let filter = wide(
            "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 300000]]]",
        );
        // The strings are NUL-terminated and remain live for the API call.
        let handle = unsafe {
            EvtQuery(
                0,
                channel.as_ptr(),
                filter.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        };
        if handle == 0 {
            return Err(io::Error::last_os_error());
        }
        let query = Query(handle);
        let mut total = 0;
        while total < LIMIT {
            let mut events: [EVT_HANDLE; 10] = [0; 10];
            let mut returned = 0;
            let requested = (LIMIT - total).min(events.len() as u32);
            // The destination has room for every requested handle.
            let ok = unsafe {
                EvtNext(
                    query.0,
                    requested,
                    events.as_mut_ptr(),
                    1_000,
                    0,
                    &mut returned,
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if error == ERROR_NO_MORE_ITEMS {
                    return Ok(total);
                }
                return Err(io::Error::from_raw_os_error(error as i32));
            }
            if returned == 0 {
                return Ok(total);
            }
            for handle in &events[..returned as usize] {
                // Each returned event handle is owned by this call. No payload is rendered.
                unsafe { EvtClose(*handle) };
            }
            total += returned;
        }
        Ok(total)
    }

    pub fn collect() -> io::Result<EventLogSummary> {
        Ok(EventLogSummary {
            system_critical_errors: count("System")?,
            application_critical_errors: count("Application")?,
        })
    }

    #[cfg(test)]
    #[test]
    fn queries_live_system_and_application_logs() {
        let summary = collect().expect("query actual Windows event channels");
        assert!(summary.system_critical_errors <= LIMIT);
        assert!(summary.application_critical_errors <= LIMIT);
    }
}

#[cfg(windows)]
pub use native::collect;

#[cfg(not(windows))]
pub fn collect() -> std::io::Result<EventLogSummary> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows event logs required",
    ))
}
