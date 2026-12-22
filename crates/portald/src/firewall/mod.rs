//! Kill switch, IPv6 and DNS leak rules. The manager describes what it wants
//! in a [`Plan`]; the system's own firewall carries it out: nftables on Linux
//! (`nft`), the packet filter on macOS (`pf`), the filtering platform on
//! Windows (`wfp`).

use anyhow::Result;
use portal_core::SplitMode;
use tracing::{debug, info, warn};

#[cfg(target_os = "linux")]
pub mod nft;
#[cfg(any(target_os = "macos", test))]
pub mod pf;
#[cfg(any(windows, test))]
pub mod wfp;

#[cfg(target_os = "linux")]
use self::nft as system;
#[cfg(target_os = "macos")]
use self::pf as system;
#[cfg(windows)]
use self::wfp as system;

pub use self::system::{own_cgroup, resolver_cgroup};

const LAN_V4: &str =
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255";
pub const LAN_V6: &str = "fe80::/10, fc00::/7, ff00::/8";

/// Everything the rules depend on. Built by the manager from the settings
/// and the connection state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Kill switch: reject everything except the tunnel and the exceptions.
    pub block: bool,
    /// Tunnel interface name.
    pub iface: String,
    /// The tunnel is up (DNS and IPv6 rules only make sense then).
    pub connected: bool,
    pub allow_lan: bool,
    pub block_ipv6: bool,
    pub dns_guard: bool,
    /// cgroup of the daemon (and the OpenVPN it starts), which must reach
    /// the VPN server while everything else is blocked.
    pub daemon_cgroup: Option<String>,
    /// cgroup of systemd-resolved, allowed to resolve the server's name
    /// while connecting.
    pub resolver_cgroup: Option<String>,
    /// Address of the VPN server once connected. With DCO the kernel sends
    /// the encrypted packets itself, outside the daemon's cgroup, so the
    /// cgroup rule alone would block the tunnel.
    pub server: Option<std::net::IpAddr>,
    /// Addresses OpenVPN may be connecting to right now, for the same
    /// reason. Only Windows needs them: elsewhere the kernel takes over
    /// after the handshake.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub remotes: Vec<std::net::IpAddr>,
    /// The firewall is always on, so the rules should outlive a restart of
    /// the computer where the system can keep them (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub persistent: bool,
    /// Split tunneling mode while it's running.
    pub split: Option<SplitMode>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        !self.block && !(self.connected && (self.block_ipv6 || self.dns_guard))
    }
}

/// Loads plans into the system's firewall. In development (`--session`) it
/// only logs.
pub struct Firewall {
    enabled: bool,
    current: Option<Plan>,
}

impl Firewall {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            current: None,
        }
    }

    /// Apply a plan if it differs from the loaded one.
    pub fn apply(&mut self, plan: &Plan) -> Result<()> {
        if self.current.as_ref() == Some(plan) {
            return Ok(());
        }
        if self.enabled {
            system::load(plan)?;
        } else {
            debug!("firewall (not applied in session mode): {plan:?}");
        }
        if plan.is_empty() {
            info!("firewall rules removed");
        } else {
            info!(
                "firewall rules loaded (block={}, connected={}, lan={}, ipv6={}, dns_guard={})",
                plan.block, plan.connected, plan.allow_lan, plan.block_ipv6, plan.dns_guard
            );
        }
        self.current = Some(plan.clone());
        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.current.as_ref().is_some_and(|p| p.block)
    }

    /// Remove our rules, e.g. on shutdown.
    pub fn clear(&mut self) {
        if let Err(e) = self.apply(&Plan::default()) {
            warn!("removing firewall rules: {e:#}");
        }
    }
}
