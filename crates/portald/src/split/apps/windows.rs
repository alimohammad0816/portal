//! Per-app split tunneling on Windows 11 24H2 and later: connection
//! policies of the filtering platform choose the network adapter by the
//! program that connects. The firewall refuses the same programs on the
//! wrong side (`firewall::wfp`), so nothing slips where a policy doesn't
//! apply. Earlier versions of Windows have no such policies, and the app
//! doesn't offer it there.

use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};
use portal_core::SplitApp;
use portal_core::split::by_app;
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::core::GUID;

use crate::firewall::wfp::{self, Cond, Engine, Held};
use crate::split::net::windows as net;
use crate::windows::{iphlp, wide};

pub const CGROUP: &str = "split";
pub const CGROUP_ROOT: &str = "";

/// Policies are numbered from here, so an earlier run's can be found.
const KEY: u128 = 0x5b7a2b1e_7d2c_4a51_9d57_70f7a1540000;
const MAX: u32 = 256;

type Add = unsafe extern "system" fn(
    HANDLE,
    *const FWPM_PROVIDER_CONTEXT3,
    FWP_IP_VERSION,
    u64,
    u32,
    *const FWPM_FILTER_CONDITION0,
    PSECURITY_DESCRIPTOR,
) -> u32;
type Delete = unsafe extern "system" fn(HANDLE, *const GUID) -> u32;

/// Missing from older versions of Windows, so found at run time.
fn api() -> Option<(Add, Delete)> {
    static API: OnceLock<Option<(Add, Delete)>> = OnceLock::new();
    *API.get_or_init(|| {
        // SAFETY: a system library that's loaded already; the signatures
        // are those of its documentation.
        unsafe {
            let lib = LoadLibraryW(wide("fwpuclnt.dll").as_ptr());
            if lib.is_null() || !by_app() {
                return None;
            }
            let add = GetProcAddress(lib, c"FwpmConnectionPolicyAdd0".as_ptr().cast())?;
            let delete = GetProcAddress(lib, c"FwpmConnectionPolicyDeleteByKey0".as_ptr().cast())?;
            Some((
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Add>(add),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Delete>(delete),
            ))
        }
    })
}

static APPS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The programs that are split.
pub fn paths() -> Vec<String> {
    APPS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub struct Tracker;

impl Tracker {
    pub fn new() -> Result<Tracker> {
        Ok(Tracker)
    }

    pub fn add(&self, _pid: u32, _manual: bool) -> Result<()> {
        bail!(
            "Windows can't move a running program out of the VPN. Add it to the split apps instead."
        )
    }

    pub fn set_apps(&mut self, apps: &[SplitApp]) {
        if !apps.is_empty() && api().is_none() {
            warn!("split: this version of Windows can't split by app");
            return;
        }
        let new: Vec<String> = apps
            .iter()
            .map(|a| a.path.clone())
            .filter(|p| std::path::Path::new(p).is_file())
            .collect();
        let old = std::mem::replace(
            &mut *APPS.lock().unwrap_or_else(|e| e.into_inner()),
            new.clone(),
        );
        if new.is_empty() && old.is_empty() {
            return;
        }
        if let Err(e) = wfp::set_apps(new.clone()) {
            warn!("split apps: {e:#}");
        }
        refresh();
        let moved: Vec<&String> = new
            .iter()
            .filter(|p| !old.contains(p))
            .chain(old.iter().filter(|p| !new.contains(p)))
            .collect();
        if !moved.is_empty() {
            close(&moved);
        }
    }

    pub fn stop(&mut self) {
        let had = std::mem::take(&mut *APPS.lock().unwrap_or_else(|e| e.into_inner()));
        if !had.is_empty() {
            clean_up();
        }
    }

    /// Nothing to count: rules go by program, not by process.
    pub fn count(&self) -> usize {
        0
    }
}

/// Close the open connections of these programs, which are on the side they
/// just left.
fn close(apps: &[&String]) {
    let mut names = std::collections::HashMap::new();
    let mut closed = 0;
    for c in iphlp::connections().unwrap_or_default() {
        let name = names.entry(c.pid).or_insert_with(|| image(c.pid));
        let ours = name
            .as_ref()
            .is_some_and(|n| apps.iter().any(|a| a.eq_ignore_ascii_case(n)));
        if ours
            && !c.peer.ip().is_loopback()
            && let (std::net::SocketAddr::V4(l), std::net::SocketAddr::V4(p)) = (c.local, c.peer)
            && iphlp::close((*l.ip(), l.port()), (*p.ip(), p.port())).is_ok()
        {
            closed += 1;
        }
    }
    if closed > 0 {
        info!("split: closed {closed} connection(s) of apps that changed sides");
    }
}

/// Full path of a process's program.
fn image(pid: u32) -> Option<String> {
    // SAFETY: the handle is closed after its only use; `len` is the size of
    // the buffer.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

fn key(n: u32) -> GUID {
    GUID::from_u128(KEY + u128::from(n))
}

/// Remove every policy of ours.
pub fn clean_up() {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    delete_all();
}

fn delete_all() {
    let Some((_, delete)) = api() else { return };
    let r = Engine::open().map(|engine| {
        for n in 0..MAX {
            // SAFETY: the engine is open and the key outlives the call. Most
            // numbers aren't in use.
            unsafe { delete(engine.raw(), &key(n)) };
        }
    });
    if let Err(e) = r {
        debug!("removing app policies: {e:#}");
    }
}

/// Point the policies at the network as it is now.
pub fn refresh() {
    let apps = paths();
    if apps.is_empty() {
        clean_up();
        return;
    }
    if let Err(e) = apply(&apps) {
        warn!("split apps: {e:#}");
    }
}

/// The hops the policies were last made for, so an unchanged network leaves
/// them alone.
static CURRENT: Mutex<Option<Made>> = Mutex::new(None);

#[derive(PartialEq)]
struct Made {
    apps: Vec<String>,
    adapters: [Option<u64>; 2],
}

fn apply(apps: &[String]) -> Result<()> {
    let (add, _) = api().context("this version of Windows can't split by app")?;
    let Some((_, hops)) = net::hops() else {
        return Ok(());
    };
    let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    let new = Made {
        apps: apps.to_vec(),
        adapters: hops.map(|h| h.map(|h| h.luid)),
    };
    if current.as_ref() == Some(&new) {
        return Ok(());
    }
    // Off by default. Until the next start of the computer, so nothing
    // stays behind.
    for family in ["ipv4", "ipv6"] {
        crate::windows::setup::run(
            "netsh",
            &[
                "interface",
                family,
                "set",
                "global",
                "routepolicies=enabled",
                "store=active",
            ],
        )?;
    }
    delete_all();
    *current = None;
    let engine = Engine::open()?;
    let mut n = 0;
    for app in apps {
        for (hop, version) in hops.iter().zip([FWP_IP_VERSION_V4, FWP_IP_VERSION_V6]) {
            let Some(hop) = hop else { continue };
            if n >= MAX {
                bail!("too many apps");
            }
            let mut held = Held::default();
            let conds = [
                held.condition(&Cond::App(app.clone()))?,
                held.condition(&Cond::NotLoopback)?,
            ];
            // The adapter is enough: its own routes tell neighbors from the
            // internet.
            let mut luid = hop.luid;
            let mut name = wide("Portal");
            // SAFETY: plain structures; the pointers set below stay valid
            // for the call.
            let code = unsafe {
                let mut setting: FWPM_NETWORK_CONNECTION_POLICY_SETTING0 = std::mem::zeroed();
                setting.r#type = FWP_NETWORK_CONNECTION_POLICY_NEXT_HOP_INTERFACE;
                setting.value.r#type = FWP_UINT64;
                setting.value.Anonymous.uint64 = &mut luid;
                let mut settings = FWPM_NETWORK_CONNECTION_POLICY_SETTINGS0 {
                    numSettings: 1,
                    settings: &mut setting,
                };
                let mut context: FWPM_PROVIDER_CONTEXT3 = std::mem::zeroed();
                context.providerContextKey = key(n);
                context.displayData.name = name.as_mut_ptr();
                context.r#type = FWPM_NETWORK_CONNECTION_POLICY_CONTEXT;
                context.Anonymous.networkConnectionPolicy = &mut settings;
                add(
                    engine.raw(),
                    &context,
                    version,
                    u64::from(MAX - n),
                    conds.len() as u32,
                    conds.as_ptr(),
                    std::ptr::null_mut(),
                )
            };
            wfp::check(code, "adding an app policy")?;
            n += 1;
        }
    }
    *current = Some(new);
    info!("split: {n} app policies");
    Ok(())
}
