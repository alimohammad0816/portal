//! `portald install` and `portald uninstall`, run by the installer: the
//! service, the drivers and adapters of the tunnel, the command line's
//! place in `PATH`, and the private folder. Installing over an earlier
//! version, or again after something broke, puts everything right.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use portal_core::names::{SERVICE_NAME, TAP_IFACE, TUNNEL_IFACE};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, LPARAM};
use windows_sys::Win32::System::Registry::REG_EXPAND_SZ;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};

use super::{data_dir, install_dir, registry, system_dir, wide};

/// Rule in Windows Firewall that lets the LAN reach the proxy gateway.
const FIREWALL_RULE: &str = "Portal";
const ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
/// Lists the drivers this computer didn't have before Portal.
const DRIVERS_FILE: &str = "drivers.txt";

/// The tunnel's drivers: hardware id, adapter name, and the driver's file.
const ADAPTERS: [(&str, &str, &str); 2] = [
    ("ovpn-dco", TUNNEL_IFACE, "ovpn-dco.inf"),
    (r"root\tap0901", TAP_IFACE, "oemvista.inf"),
];

/// A program that comes with Windows, without a console window.
fn system_tool(name: &str) -> Command {
    quiet(&system_dir().join(format!("{name}.exe")))
}

/// Run without a console window or input.
pub fn quiet(program: &Path) -> Command {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null());
    cmd
}

fn output(cmd: &mut Command) -> Result<String> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let out = cmd.output().with_context(|| format!("running {name}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // pnputil: 259 = nothing to do, 3010 = done, but needs a restart.
    if !matches!(out.status.code(), Some(0 | 259 | 3010)) {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{name} ({}): {} {}", out.status, text.trim(), err.trim());
    }
    Ok(text)
}

/// Run a program that comes with Windows; its output.
pub fn run<S: AsRef<OsStr>>(name: &str, args: &[S]) -> Result<String> {
    output(system_tool(name).args(args))
}

pub fn install() -> Result<()> {
    let step = |what: &str| println!("{what}");
    // First, so nothing holds the drivers and files.
    step("Stopping the service");
    stop_service()?;
    step("Making the private folder");
    private_dir(&data_dir())?;
    step("Installing the network drivers");
    drivers()?;
    adapters()?;
    step("Registering the service");
    firewall_rule()?;
    path(true)?;
    let service = register()?;
    service
        .start::<&OsStr>(&[])
        .context("starting the service")?;
    wait_for(&service, ServiceState::Running)?;
    step("Portal's service is running");
    Ok(())
}

/// Take everything out again. Goes on past what fails, and reports it at
/// the end. Profiles and settings stay unless `purge` is given.
pub fn uninstall(purge: bool) -> Result<()> {
    let mut failed = Vec::new();
    let start = Instant::now();
    let mut step = |what: &str, r: Result<()>| match r {
        Ok(()) => println!("{what}: done ({:.1}s)", start.elapsed().as_secs_f32()),
        Err(e) => failed.push(format!("{what}: {e:#}")),
    };
    step("Service", unregister());
    super::clean_up(&data_dir().join("run"));
    step("Firewall", crate::firewall::wfp::remove_all());
    step("Windows Firewall", remove_firewall_rule());
    step("PATH", path(false));
    step("Network adapters", remove_adapters());
    step("Network drivers", remove_drivers());
    if purge {
        let dir = data_dir();
        let r = match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", dir.display()))
            }
            _ => Ok(()),
        };
        step("Profiles and settings", r);
    }
    ensure!(failed.is_empty(), "{}", failed.join("\n"));
    Ok(())
}

// ----------------------------------------------------------------- service --

/// Tell a service that its settings changed.
pub fn notify_service(name: &str) -> Result<()> {
    use windows_sys::Win32::System::Services::{
        ControlService, SERVICE_CONTROL_PARAMCHANGE, SERVICE_STATUS,
    };
    let service = manager(ServiceManagerAccess::CONNECT)?
        .open_service(name, ServiceAccess::PAUSE_CONTINUE)
        .with_context(|| format!("opening the service {name}"))?;
    // SAFETY: the handle is open, and the status is a plain out parameter.
    let ok = unsafe {
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(
            service.raw_handle(),
            SERVICE_CONTROL_PARAMCHANGE,
            &mut status,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("notifying the service {name}"));
    }
    Ok(())
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .context("reaching the service manager (run this as administrator)")
}

/// The service, if it's registered.
fn open(access: ServiceAccess) -> Result<Option<Service>> {
    match manager(ServiceManagerAccess::CONNECT)?.open_service(SERVICE_NAME, access) {
        Ok(s) => Ok(Some(s)),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(e) => Err(e).context("opening the service"),
    }
}

fn wait_for(service: &Service, state: ServiceState) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(30);
    while service.query_status()?.current_state != state {
        ensure!(Instant::now() < end, "the service didn't get to {state:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Stop the service and wait until its program has ended, so its files can
/// be replaced.
pub fn stop_service() -> Result<()> {
    let Some(service) = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? else {
        return Ok(());
    };
    let status = service.query_status()?;
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    // Fails while it's stopping already.
    let _ = service.stop();
    wait_for(&service, ServiceState::Stopped)?;
    if let Some(pid) = status.process_id {
        wait_for_exit(pid);
    }
    Ok(())
}

fn wait_for_exit(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: the handle is closed after its only use.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(h, 10_000);
            CloseHandle(h);
        }
    }
}

fn register() -> Result<Service> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Portal VPN".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: install_dir().join("portald.exe"),
        launch_arguments: vec![OsString::from("service")],
        dependencies: Vec::new(),
        // The system's own account.
        account_name: None,
        account_password: None,
    };
    let service = match open(access)? {
        Some(s) => {
            s.change_config(&info).context("updating the service")?;
            s
        }
        None => manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?
            .create_service(&info, access)
            .context("registering the service")?,
    };
    service.set_description("Runs Portal's VPN connections and their firewall.")?;
    // After a crash it comes back at once, like under systemd.
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(1), restart(2), restart(10)]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    Ok(service)
}

fn unregister() -> Result<()> {
    stop_service()?;
    if let Some(s) = open(ServiceAccess::DELETE)? {
        s.delete().context("removing the service")?;
    }
    Ok(())
}

// ----------------------------------------------------------------- drivers --

/// Driver packages in Windows' store that came from the file `inf`, by
/// their published names (`oem12.inf`). The labels are in the system's
/// language, so only the names count.
fn published(list: &str, inf: &str) -> Vec<String> {
    list.replace("\r\n", "\n")
        .split("\n\n")
        .filter(|block| block.to_ascii_lowercase().contains(inf))
        .filter_map(|block| {
            block
                .split_whitespace()
                .find(|w| w.to_ascii_lowercase().starts_with("oem") && w.ends_with(".inf"))
                .filter(|w| !w.eq_ignore_ascii_case(inf))
                .map(str::to_string)
        })
        .collect()
}

fn driver_list() -> Result<String> {
    run("pnputil", &["/enum-drivers"])
}

fn drivers() -> Result<()> {
    let known = data_dir().join(DRIVERS_FILE);
    let before = driver_list()?;
    // The first build of Windows 11.
    let system = if portal_core::split::windows_build() >= 22000 {
        "win11"
    } else {
        "win10"
    };
    let mut new: Vec<String> = std::fs::read_to_string(&known)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    for (_, _, inf) in ADAPTERS {
        // Other OpenVPN programs use the same drivers; theirs must outlive
        // Portal.
        if published(&before, inf).is_empty() && !new.iter().any(|n| n == inf) {
            new.push(inf.to_string());
        }
        let file = install_dir().join("drivers").join(system).join(inf);
        run(
            "pnputil",
            &[
                OsStr::new("/add-driver"),
                file.as_os_str(),
                OsStr::new("/install"),
            ],
        )?;
    }
    std::fs::write(&known, new.join("\n"))?;
    Ok(())
}

fn tapctl(args: &[&str]) -> Result<String> {
    output(quiet(&install_dir().join("openvpn").join("tapctl.exe")).args(args))
}

fn adapters() -> Result<()> {
    for (hwid, name, _) in ADAPTERS {
        if super::iphlp::luid_of(name).is_none() {
            tapctl(&["create", "--hwid", hwid, "--name", name])
                .with_context(|| format!("making the network adapter {name}"))?;
        }
    }
    super::ready_adapter();
    Ok(())
}

fn remove_adapters() -> Result<()> {
    for (_, name, _) in ADAPTERS {
        if super::iphlp::luid_of(name).is_some() {
            tapctl(&["delete", name])?;
        }
    }
    Ok(())
}

fn remove_drivers() -> Result<()> {
    let known = std::fs::read_to_string(data_dir().join(DRIVERS_FILE)).unwrap_or_default();
    let list = driver_list()?;
    for inf in known.lines() {
        for name in published(&list, inf) {
            // Fails if another program made adapters with it since. Then
            // it's theirs now.
            if let Err(e) = run("pnputil", &["/delete-driver", &name]) {
                println!("{inf} stays: {e:#}");
            }
        }
    }
    let _ = std::fs::remove_file(data_dir().join(DRIVERS_FILE));
    Ok(())
}

// ------------------------------------------------------------------ system --

/// Make a folder that only the system and administrators can look into.
fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dir = dir.as_os_str();
    run(
        "icacls",
        &[
            dir,
            OsStr::new("/inheritance:r"),
            OsStr::new("/grant:r"),
            OsStr::new("*S-1-5-18:(OI)(CI)F"),
            OsStr::new("/grant:r"),
            OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
        ],
    )?;
    Ok(())
}

fn firewall_rule() -> Result<()> {
    remove_firewall_rule()?;
    let program = format!("program={}", install_dir().join("portald.exe").display());
    let name = format!("name={FIREWALL_RULE}");
    run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &name,
            "dir=in",
            "action=allow",
            "protocol=TCP",
            "remoteip=localsubnet",
            &program,
        ],
    )?;
    Ok(())
}

fn remove_firewall_rule() -> Result<()> {
    let name = format!("name={FIREWALL_RULE}");
    // Fails when there's none.
    let _ = run(
        "netsh",
        &["advfirewall", "firewall", "delete", "rule", &name],
    );
    Ok(())
}

/// `PATH` with `dir` in it once, or not at all.
fn edit_path(path: &str, dir: &str, add: bool) -> String {
    let same = |p: &str| {
        p.trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(dir)
    };
    let mut parts: Vec<&str> = path.split(';').filter(|p| !same(p)).collect();
    if add {
        while parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        parts.push(dir);
    }
    parts.join(";")
}

/// Put the folder with `portal.exe` into the system's `PATH`, or take it
/// out.
fn path(add: bool) -> Result<()> {
    let key = registry::create(ENVIRONMENT)?;
    let (old, kind) = key
        .text("Path")?
        .unwrap_or_else(|| (String::new(), REG_EXPAND_SZ));
    let new = edit_path(&old, &cli_dir().to_string_lossy(), add);
    if new == old {
        return Ok(());
    }
    key.set_text_as("Path", &new, kind)?;
    let what = wide("Environment");
    // SAFETY: the text outlives the call, which waits a second per window
    // at most.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            what.as_ptr() as LPARAM,
            SMTO_ABORTIFHUNG,
            1000,
            std::ptr::null_mut(),
        );
    }
    Ok(())
}

/// The command line has a folder of its own: everything in the app's would
/// be in `PATH` otherwise.
fn cli_dir() -> PathBuf {
    install_dir().join("bin")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_path() {
        let dir = r"C:\Program Files\Portal\bin";
        let old = r"%SystemRoot%\system32;C:\Tools;";
        let new = edit_path(old, dir, true);
        assert_eq!(new, format!(r"%SystemRoot%\system32;C:\Tools;{dir}"));
        assert_eq!(edit_path(&new, dir, true), new);
        assert_eq!(
            edit_path(&new, dir, false),
            r"%SystemRoot%\system32;C:\Tools"
        );
        assert_eq!(edit_path(old, dir, false), old, "not in it");
        assert_eq!(
            edit_path("", dir, true),
            format!(";{dir}").trim_start_matches(';')
        );
    }

    #[test]
    fn finds_driver_packages() {
        let list = "Microsoft PnP Utility\r\n\r\nPublished Name:     oem12.inf\r\nOriginal Name:      ovpn-dco.inf\r\nProvider Name:      OpenVPN, Inc\r\n\r\nPublished Name:     oem3.inf\r\nOriginal Name:      prnms009.inf\r\n";
        assert_eq!(published(list, "ovpn-dco.inf"), ["oem12.inf"]);
        assert!(published(list, "oemvista.inf").is_empty());
    }
}
