use crate::{agent_client, enroll, monitor, server_url, Enrolled};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
            CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL},
};

const NAME: &str = "ESPAgent";
const MAX_STATE: u64 = 16_384;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize, Deserialize)]
struct EnrollmentState {
    server: String,
    endpoint: Enrolled,
}

fn state_path() -> io::Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name("esp-agent.state"))
}

fn crypt(input: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // DPAPI does not modify the input. Output is Windows-owned until LocalFree.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(bytes)
}

fn secure_state_file(path: &std::path::Path) -> io::Result<File> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Dedicated file ACL: administrators and SYSTEM can manage it; LocalService only reads it.
    let acl: Vec<u16> = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;LS)"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let result = if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_handle(handle) })
    };
    unsafe { LocalFree(descriptor) };
    result
}

pub fn provision() -> Result<()> {
    let path = state_path()?;
    let mut file = secure_state_file(&path)?;
    let result: Result<()> = (|| {
        let server = server_url(&env::var("ESP_SERVER_URL")?)?;
        let endpoint = enroll(&agent_client()?, &server)?;
        let state = EnrollmentState {
            server: server.to_string(),
            endpoint,
        };
        file.write_all(&crypt(&serde_json::to_vec(&state)?, true)?)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if result.is_err() {
        std::fs::remove_file(path)?;
    }
    result
}

fn read_state() -> Result<EnrollmentState> {
    let mut bytes = Vec::new();
    File::open(state_path()?)?
        .take(MAX_STATE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_STATE {
        return Err("invalid enrollment state size".into());
    }
    Ok(serde_json::from_slice(&crypt(&bytes, false)?)?)
}

define_windows_service!(service_entry, service_main);

pub fn dispatch() -> Result<()> {
    service_dispatcher::start(NAME, service_entry)?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    let _ = run_service();
}

fn run_service() -> Result<()> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let handle = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = sender.try_send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accepts, exit| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepts,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    let mut stopping = false;
    let result = (|| {
        let state = read_state()?;
        let server = server_url(&state.server)?;
        let client = agent_client()?;
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))?;
        monitor(&client, &server, &state.endpoint, |duration| {
            stopping |= !matches!(
                receiver.recv_timeout(duration),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            stopping
        })
    })();
    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if result.is_ok() { 0 } else { 1064 },
    ))?;
    result
}

fn spec(start_type: ServiceStartType) -> Result<ServiceInfo> {
    Ok(ServiceInfo {
        name: NAME.into(),
        display_name: "ESP Endpoint Agent".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path: env::current_exe()?,
        launch_arguments: vec!["--service".into()],
        dependencies: vec![],
        account_name: Some(r"NT AUTHORITY\LocalService".into()),
        account_password: None,
    })
}

pub fn register() -> Result<()> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)?;
    let service = manager.create_service(
        &spec(ServiceStartType::OnDemand)?,
        ServiceAccess::CHANGE_CONFIG,
    )?;
    service.set_description("Reports authorized Windows endpoint health and network metadata.")?;
    Ok(())
}

pub fn start() -> Result<()> {
    read_state()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG,
    )?;
    service.start::<&str>(&[])?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match service.query_status()?.current_state {
            ServiceState::Running => break,
            ServiceState::Stopped => return Err("service stopped before becoming ready".into()),
            _ if Instant::now() >= deadline => return Err("service startup timed out".into()),
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    service.change_config(&spec(ServiceStartType::AutoStart)?)?;
    Ok(())
}

pub fn remove() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1060) => {
            return Ok(())
        }
        Err(error) => return Err(error.into()),
    };
    if service.query_status()?.current_state != ServiceState::Stopped {
        if service.query_status()?.current_state != ServiceState::StopPending {
            service.stop()?;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while service.query_status()?.current_state != ServiceState::Stopped {
            if Instant::now() >= deadline {
                return Err("service shutdown timed out".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    service.delete()?;
    Ok(())
}

#[cfg(test)]
#[test]
fn machine_dpapi_round_trip() {
    let message = b"ESP DPAPI round-trip check";
    let protected = crypt(message, true).unwrap();
    assert_ne!(protected, message);
    assert_eq!(crypt(&protected, false).unwrap(), message);
}
