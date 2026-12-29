use crate::{agent_client, enroll, enrollment_input, monitor, server_url, spool::Spool, Enrolled};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::MetadataExt, io::FromRawHandle},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
        ServiceExitCode, ServiceInfo, ServiceSidType, ServiceStartType, ServiceState,
        ServiceStatus, ServiceType,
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
    Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT,
    },
};

const NAME: &str = "ESPAgent";
// Stable SCM service SID for NAME, as reported by Windows for ESPAgent.
const SERVICE_SID: &str = "S-1-5-80-1653836922-1398883049-1451791613-3834717714-1810180126";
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

fn spool_dir() -> io::Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name("esp-agent.queue"))
}

fn check_spool_dir(path: &std::path::Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "Agent spool directory is not a regular directory",
        ));
    }
    Ok(())
}

fn create_spool_dir() -> Result<()> {
    let path = spool_dir()?;
    if path.exists() {
        check_spool_dir(&path)?;
        return Ok(());
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let acl: Vec<u16> =
        format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{SERVICE_SID})")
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
        return Err(io::Error::last_os_error().into());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe { LocalFree(descriptor) };
    Ok(result?)
}

pub fn prepare_spool() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        NAME,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG,
    )?;
    // Keep an existing restricted token configuration, if managed by the administrator.
    if matches!(service.get_config_service_sid_info()?, ServiceSidType::None) {
        service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
    }
    create_spool_dir()
}

fn crypt(input: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    crypt_with_scope(input, protect, CRYPTPROTECT_LOCAL_MACHINE)
}

pub(crate) fn crypt_user(input: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    crypt_with_scope(input, protect, 0)
}

fn crypt_with_scope(input: &[u8], protect: bool, scope: u32) -> io::Result<Vec<u8>> {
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
                scope | CRYPTPROTECT_UI_FORBIDDEN,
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
        let (server, seed) = enrollment_input()?;
        let endpoint = enroll(&agent_client()?, &server, &seed)?;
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
        let directory = spool_dir()?;
        check_spool_dir(&directory)?;
        let endpoint_id = uuid::Uuid::parse_str(&state.endpoint.endpoint_id)?;
        let queue = Spool::open(Some(&directory.join(format!("{endpoint_id}.sqlite"))))?;
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))?;
        let scan_config = env::current_exe()?.with_file_name("esp-agent.scan.json");
        monitor(
            &client,
            &server,
            &state.endpoint,
            queue,
            Some(scan_config),
            |duration| {
                stopping |= !matches!(
                    receiver.recv_timeout(duration),
                    Err(mpsc::RecvTimeoutError::Timeout)
                );
                stopping
            },
        )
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
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE,
    )?;
    let setup =
        service.set_description("Reports authorized Windows endpoint health and network metadata.");
    let initialized = (|| -> Result<()> {
        setup?;
        service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
        create_spool_dir()
    })();
    if initialized.is_err() {
        service.delete()?;
    }
    initialized?;
    Ok(())
}

pub fn start() -> Result<()> {
    read_state()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG,
    )?;
    start_service(&service)?;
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
    stop_service(&service)?;
    service.delete()?;
    Ok(())
}

fn stop_service(service: &Service) -> Result<()> {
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
    Ok(())
}

pub fn upgrade(target: &std::path::Path) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        NAME,
        ServiceAccess::QUERY_CONFIG
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::STOP
            | ServiceAccess::START,
    )?;
    let config = service.query_config()?;
    let expected = format!("\"{}\" --service", target.display());
    if !config
        .executable_path
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected)
    {
        return Err("service does not use the expected installed agent path".into());
    }
    let meta = std::fs::symlink_metadata(target)?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("installed agent is not a regular executable".into());
    }

    let restart = match service.query_status()?.current_state {
        ServiceState::Running => true,
        ServiceState::Stopped => false,
        _ => return Err("service is transitioning; retry setup after it settles".into()),
    };
    let staged = target.with_extension("upgrade-stage");
    let backup = target.with_extension("upgrade-backup");
    if backup.try_exists()? || staged.try_exists()? {
        return Err("an interrupted upgrade needs recovery before setup can continue".into());
    }

    let mut new_binary = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let copy = (|| -> io::Result<()> {
        io::copy(&mut File::open(env::current_exe()?)?, &mut new_binary)?;
        new_binary.sync_all()
    })();
    drop(new_binary);
    let mut backed_up = false;
    let result = copy.map_err(Into::into).and_then(|()| -> Result<()> {
        stop_service(&service)?;
        std::fs::rename(target, &backup)?;
        backed_up = true;
        std::fs::rename(&staged, target)?;
        if !std::process::Command::new(target)
            .arg("--prepare-spool")
            .status()?
            .success()
        {
            return Err("could not prepare the installed service queue".into());
        }
        if restart {
            start_service(&service)?;
        }
        Ok(())
    });
    if let Err(error) = result {
        if backed_up {
            stop_service(&service)?;
            if target.try_exists()? {
                std::fs::remove_file(target)?;
            }
            std::fs::rename(&backup, target)?;
        }
        if restart && service.query_status()?.current_state != ServiceState::Running {
            start_service(&service)?;
        }
        if staged.try_exists()? {
            std::fs::remove_file(staged)?;
        }
        return Err(error);
    }
    std::fs::remove_file(backup)?;
    Ok(())
}

fn start_service(service: &Service) -> Result<()> {
    service.start::<&str>(&[])?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match service.query_status()?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => return Err("service exited before becoming ready".into()),
            _ if Instant::now() >= deadline => return Err("service startup timed out".into()),
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

#[cfg(test)]
#[test]
fn machine_dpapi_round_trip() {
    let message = b"ESP DPAPI round-trip check";
    let protected = crypt(message, true).unwrap();
    assert_ne!(protected, message);
    assert_eq!(crypt(&protected, false).unwrap(), message);
}
