//! Shared pieces used by the daemon (`portald`), the CLI (`portal`) and the
//! desktop app: the D-Bus contract, the data model sent over it, and the
//! OpenVPN config parser/sanitizer.

pub mod blocking;
pub mod client;
pub mod model;
pub mod names;
pub mod ovpn;
pub mod package;
#[cfg(windows)]
pub mod pipe;
pub mod proxy;
pub mod split;

pub use blocking::{BlockingSettings, BlocklistStatus};
pub use model::{
    AuthKind, ConnState, ConnectionProxy, DnsMode, FirewallMode, InputKind, InputRequest, Profile,
    ProfileEdit, ProxyGateway, ProxyKind, Secrets, Settings, SplitApp, SplitMode, SplitSettings,
    Status,
};
pub use proxy::DaemonProxy;
