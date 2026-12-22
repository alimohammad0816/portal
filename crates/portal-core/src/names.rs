//! Well-known names. Kept in one place so the product name can change
//! without hunting through three binaries and the packaging files.

/// Bus name the daemon owns on the system bus (or session bus in dev mode).
pub const BUS_NAME: &str = "io.github.alimohammad0816.Portal.Daemon1";
/// Object path of the single daemon object.
pub const OBJECT_PATH: &str = "/io/github/alimohammad0816/Portal/Daemon1";
/// D-Bus interface name.
pub const INTERFACE: &str = "io.github.alimohammad0816.Portal.Daemon1";

/// polkit action for connecting and disconnecting.
pub const ACTION_CONNECT: &str = "io.github.alimohammad0816.Portal.connect";
/// polkit action for importing, editing and removing profiles.
pub const ACTION_MANAGE_PROFILES: &str = "io.github.alimohammad0816.Portal.manage-profiles";
/// polkit action for changing firewall and DNS settings.
pub const ACTION_SETTINGS: &str = "io.github.alimohammad0816.Portal.change-settings";
/// Name of the tunnel interface the daemon creates.
#[cfg(not(any(target_os = "macos", windows)))]
pub const TUNNEL_IFACE: &str = "portal0";
/// Name of the tunnel interface the daemon creates. macOS only knows
/// numbered ones; it hands out low numbers to its own.
#[cfg(target_os = "macos")]
pub const TUNNEL_IFACE: &str = "utun147";
/// Name of the network adapter the installer makes for the tunnel. It uses
/// OpenVPN's fast kernel driver (DCO).
#[cfg(windows)]
pub const TUNNEL_IFACE: &str = "Portal";
/// A second one with the older TAP driver, for profiles DCO can't serve.
#[cfg(windows)]
pub const TAP_IFACE: &str = "Portal TAP";
/// polkit action for installing a signed app update.
pub const ACTION_UPDATE: &str = "io.github.alimohammad0816.Portal.update";

/// GitHub `owner/repo` that publishes releases, baked in at build time by
/// the release workflow. `None` in local builds: update checks are off.
pub const UPDATE_REPO: Option<&str> = option_env!("PORTAL_UPDATE_REPO");

/// Where the daemon listens on macOS, which has no system bus.
#[cfg(target_os = "macos")]
pub const SOCKET_PATH: &str = "/var/run/portald.sock";
/// Folder with the daemon, OpenVPN and the CLI on macOS. Only root can
/// write to it or to the folders above.
#[cfg(target_os = "macos")]
pub const HELPER_DIR: &str = "/Library/PrivilegedHelperTools/io.github.alimohammad0816.Portal";

/// Where the daemon listens on Windows, which has no system bus.
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\io.github.alimohammad0816.Portal";
/// Name of the Windows service.
#[cfg(windows)]
pub const SERVICE_NAME: &str = "portald";
