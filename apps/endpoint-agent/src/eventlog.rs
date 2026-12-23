use serde::Serialize;

#[derive(Serialize)]
pub struct EventLogSummary {
    pub system_critical_errors: u32,
    pub application_critical_errors: u32,
}

#[derive(Serialize)]
pub struct AuditEvent {
    pub event_id: u16,
    pub occurred_at: u64,
}

#[cfg(windows)]
mod native {
    use super::{AuditEvent, EventLogSummary};
    use std::io;
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_NO_MORE_ITEMS},
        System::EventLog::{
            EvtChannelConfigEnabled, EvtClose, EvtCreateRenderContext, EvtGetChannelConfigProperty,
            EvtNext, EvtOpenChannelConfig, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
            EvtRender, EvtRenderContextValues, EvtRenderEventValues, EvtVarTypeBoolean,
            EvtVarTypeFileTime, EvtVarTypeUInt16, EVT_HANDLE, EVT_VARIANT,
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

    pub fn enabled(channel: &str) -> io::Result<bool> {
        let channel = wide(channel);
        let handle = unsafe { EvtOpenChannelConfig(0, channel.as_ptr(), 0) };
        if handle == 0 {
            return Err(io::Error::last_os_error());
        }
        let config = Query(handle);
        let mut value: EVT_VARIANT = unsafe { std::mem::zeroed() };
        let mut used = 0;
        let ok = unsafe {
            EvtGetChannelConfigProperty(
                config.0,
                EvtChannelConfigEnabled,
                0,
                std::mem::size_of::<EVT_VARIANT>() as u32,
                &mut value,
                &mut used,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if value.Type != EvtVarTypeBoolean as u32 {
            return Err(io::Error::other(
                "Unexpected Windows event-channel property type",
            ));
        }
        Ok(unsafe { value.Anonymous.BooleanVal } != 0)
    }

    fn render_metadata(context: EVT_HANDLE, event: EVT_HANDLE) -> Option<AuditEvent> {
        // Render precisely two fixed-size system properties, never the event payload.
        let mut values: [EVT_VARIANT; 2] = unsafe { std::mem::zeroed() };
        let (mut used, mut count) = (0, 0);
        let ok = unsafe {
            EvtRender(
                context,
                event,
                EvtRenderEventValues,
                std::mem::size_of_val(&values) as u32,
                values.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        };
        if ok == 0
            || count != 2
            || values[0].Type != EvtVarTypeUInt16 as u32
            || values[1].Type != EvtVarTypeFileTime as u32
        {
            return None;
        }
        let time = unsafe { values[1].Anonymous.FileTimeVal };
        Some(AuditEvent {
            event_id: unsafe { values[0].Anonymous.UInt16Val },
            occurred_at: time.checked_sub(116_444_736_000_000_000)? / 10_000_000,
        })
    }

    pub fn audit(channel: &str, filter: &str) -> io::Result<(u32, Vec<AuditEvent>)> {
        let event_id = wide("Event/System/EventID");
        let time = wide("Event/System/TimeCreated/@SystemTime");
        let paths = [event_id.as_ptr(), time.as_ptr()];
        let context = unsafe {
            EvtCreateRenderContext(paths.len() as u32, paths.as_ptr(), EvtRenderContextValues)
        };
        let context = (context != 0).then(|| Query(context));
        let mut recent = Vec::with_capacity(8);
        let count = count(channel, filter, |event| {
            if recent.len() < 8 {
                if let Some(record) = context
                    .as_ref()
                    .and_then(|handle| render_metadata(handle.0, event))
                {
                    recent.push(record);
                }
            }
        })?;
        Ok((count, recent))
    }

    fn count(channel: &str, filter: &str, mut inspect: impl FnMut(EVT_HANDLE)) -> io::Result<u32> {
        let channel = wide(channel);
        let filter = wide(filter);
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
                let event = Query(*handle);
                inspect(event.0);
            }
            total += returned;
        }
        Ok(total)
    }

    pub fn collect() -> io::Result<EventLogSummary> {
        let error_filter =
            "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 300000]]]";
        Ok(EventLogSummary {
            system_critical_errors: count("System", error_filter, |_| {})?,
            application_critical_errors: count("Application", error_filter, |_| {})?,
        })
    }

    #[cfg(test)]
    #[test]
    fn queries_live_system_and_application_logs() {
        let summary = collect().expect("query actual Windows event channels");
        assert!(summary.system_critical_errors <= LIMIT);
        assert!(summary.application_critical_errors <= LIMIT);
    }

    #[cfg(test)]
    #[test]
    fn reads_system_event_ids_and_times_without_rendering_messages() {
        let (count, events) = audit("System", "*").expect("query Windows System metadata");
        if count > 0 {
            assert!(!events.is_empty(), "system events did not expose metadata");
            assert!(events.iter().all(|event| event.occurred_at > 0));
        }
    }
}

#[cfg(windows)]
pub use native::{audit, collect, enabled};

#[cfg(not(windows))]
pub fn collect() -> std::io::Result<EventLogSummary> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows event logs required",
    ))
}
