//! Per-app split tunneling. Linux moves processes into a cgroup (`linux`).
//! macOS only offers this to network extensions signed with a paid Apple
//! developer account, so there it's missing (`macos`), and the app doesn't
//! offer it.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
pub use self::linux::{CGROUP, CGROUP_ROOT, Tracker};
#[cfg(target_os = "macos")]
pub use self::macos::{CGROUP, CGROUP_ROOT, Tracker};
