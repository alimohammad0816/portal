//! Which network we're on, so Portal can connect by itself on networks you
//! haven't marked as trusted.

use serde::Serialize;

#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "linux")]
mod network_manager;
#[cfg(windows)]
mod nlm;

#[cfg(target_os = "macos")]
pub use self::mac::{allow_names, current, watch};
#[cfg(target_os = "linux")]
pub use self::network_manager::{current, watch};
#[cfg(windows)]
pub use self::nlm::{current, watch};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Network {
    /// Connection name; for Wi-Fi this is normally the network name. Empty
    /// when macOS doesn't let us know it.
    pub name: String,
    pub wireless: bool,
}

#[cfg(test)]
mod tests {
    /// Reads the real state: `cargo test -p portal-desktop -- --ignored network`.
    #[tokio::test]
    #[ignore]
    async fn network_reads_primary_connection() {
        let n = super::current().await;
        eprintln!("primary network: {n:?}");
    }
}
