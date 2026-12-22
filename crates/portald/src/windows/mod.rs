//! What systemd and polkit do for the daemon on Linux: running as a
//! service, deciding who may control the VPN, keeping the log small, and
//! installing the drivers and rules the tunnel needs.

pub mod iphlp;
pub mod job;
pub mod log;
pub mod peer;
pub mod registry;
pub mod service;
pub mod setup;

use std::path::{Path, PathBuf};

/// A string for Windows: UTF-16 with a zero at the end.
pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}

/// What an error code means, in the system's words.
pub fn message(code: u32) -> String {
    match std::io::Error::from_raw_os_error(code as i32) {
        // Firewall errors have no text of their own.
        e if code >= 0x8000_0000 => format!("{e} ({code:#x})"),
        e => e.to_string(),
    }
}

/// `C:\Windows\System32`.
pub fn system_dir() -> PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    // SAFETY: the buffer is as long as the call is told.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    PathBuf::from(String::from_utf16_lossy(&buf[..len.min(buf.len())]))
}

/// Folder with the app, the daemon and the CLI. Only administrators can
/// write to it.
pub fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Portal"))
}

/// Profiles, settings, lists and the log. Only the system and
/// administrators can look into it.
pub fn data_dir() -> PathBuf {
    install_dir().join("data")
}

/// Servers of the last connection, whose routes OpenVPN may leave behind.
const SERVERS_FILE: &str = "servers.txt";

/// Note which servers OpenVPN is about to make routes for.
pub fn remember_servers(dir: &Path, ips: &[std::net::IpAddr]) {
    let list: Vec<String> = ips.iter().map(ToString::to_string).collect();
    if let Err(e) = std::fs::write(dir.join(SERVERS_FILE), list.join("\n")) {
        tracing::warn!("noting the servers: {e}");
    }
}

/// Have the tunnel's adapter work as soon as it's connected. Called when
/// it's made and before each connection, since Windows forgets some of it.
/// The TAP adapter plays an ordinary network, and OpenVPN waits for it.
pub fn ready_adapter() {
    let Some(luid) = iphlp::luid_of(portal_core::names::TUNNEL_IFACE) else {
        return;
    };
    if let Err(e) = iphlp::trust_addresses(luid) {
        tracing::warn!("{e:#}");
    }
    // Windows would announce the computer's name over NetBIOS, and OpenVPN
    // wait three seconds for that. This counts from the next time the
    // adapter is connected.
    if let Some(guid) = iphlp::guid_of(luid) {
        let key =
            format!(r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{guid}");
        let off = registry::create(&key).and_then(|k| k.set_number("NetbiosOptions", 2));
        if let Err(e) = off {
            tracing::warn!("turning NetBIOS off: {e:#}");
        }
    }
}

/// Remove what an OpenVPN that was killed leaves: the tunnel's addresses and
/// routes, and the servers' own routes, which would lead nowhere on another network.
pub fn remove_routes(dir: &Path) {
    let servers = std::fs::read_to_string(dir.join(SERVERS_FILE)).unwrap_or_default();
    let servers: Vec<std::net::IpAddr> = servers.lines().filter_map(|l| l.parse().ok()).collect();
    let tunnels = crate::split::net::windows::tunnel_luids();
    let routes = iphlp::routes().unwrap_or_default();
    for r in routes.iter().filter(|r| r.manual) {
        let host = r.dest.1 == if r.dest.0.is_ipv4() { 32 } else { 128 };
        if (tunnels.contains(&r.hop.luid) || (host && servers.contains(&r.dest.0)))
            && let Err(e) = iphlp::delete_route(r.dest, r.hop)
        {
            tracing::debug!("deleting {:?}: {e:#}", r.dest);
        }
    }
    // Its addresses too, except the ones Windows gives every adapter.
    let link_local = |ip: &std::net::IpAddr| match ip {
        std::net::IpAddr::V4(ip) => ip.is_link_local(),
        std::net::IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    for a in iphlp::addresses().unwrap_or_default() {
        if tunnels.contains(&a.luid)
            && !link_local(&a.ip)
            && let Err(e) = iphlp::delete_address(&a)
        {
            tracing::debug!("deleting {}: {e:#}", a.ip);
        }
    }
}

/// Undo what a crashed run may have left: its routes, DNS and app rules.
/// The manager replaces the firewall's rules; until then they stay, so an
/// always-on firewall has no gap.
pub fn clean_up(runtime_dir: &Path) {
    if let Err(e) = crate::split::net::windows::remove_routes() {
        tracing::warn!("removing old split routes: {e:#}");
    }
    remove_routes(runtime_dir);
    crate::split::apps::clean_up();
    crate::dns::reset();
}
