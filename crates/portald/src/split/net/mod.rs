//! Which way packets leave: the kernel side of split tunneling. Linux marks
//! packets with nftables and routes them by mark (`linux`); macOS has no such
//! marks, so split destinations get routes of their own and the packet filter
//! refuses them on the wrong side (`macos`). Windows works the same way with
//! its filtering platform (`windows`).

use std::net::{IpAddr, SocketAddrV4};

use portal_core::SplitMode;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(any(target_os = "macos", test))]
pub mod rtmsg;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
use self::linux as system;
#[cfg(target_os = "macos")]
use self::macos as system;
#[cfg(windows)]
use self::windows as system;

pub use self::system::{
    add_dynamic, claim_loopback, forget_dynamic, iface_addrs, prepare_socket, set_direct_v6,
    set_static, start, stop, sync_direct, watch,
};

/// The side one of the daemon's own connections leaves on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Like any traffic that isn't split.
    Default,
    /// Outside the tunnel (exclude mode).
    Direct,
    /// Through the tunnel (include mode).
    Tunnel,
}

/// Which families can leave directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Direct {
    pub v4: bool,
    pub v6: bool,
}

/// What split tunneling needs to know to start.
#[derive(Debug, Clone)]
pub struct Spec {
    pub mode: SplitMode,
    /// The tunnel's interface.
    #[cfg_attr(windows, allow(dead_code))]
    pub iface: String,
    /// The daemon's own cgroup (Linux), whose traffic is never touched.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub daemon_cgroup: Option<String>,
    /// Send every plain DNS lookup here (the DNS proxy), whichever server it
    /// was meant for.
    pub capture_dns: Option<SocketAddrV4>,
    /// Listed networks and country ranges.
    pub static_v4: Vec<String>,
    pub static_v6: Vec<String>,
    /// The VPN server, whose route leads to the physical network.
    pub server: Option<IpAddr>,
}

pub async fn add_dynamic_async(entries: Vec<(IpAddr, u32)>) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || add_dynamic(&entries)).await?
}
