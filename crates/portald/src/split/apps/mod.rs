//! Per-app split tunneling. Linux moves processes into a cgroup (`linux`).
//! macOS only offers this to network extensions signed with a paid Apple
//! developer account, so there it's missing (`macos`), and the app doesn't
//! offer it. Windows 11 24H2 and later can route by program (`windows`).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use self::linux::{CGROUP, CGROUP_ROOT, Tracker};
#[cfg(target_os = "macos")]
pub use self::macos::{CGROUP, CGROUP_ROOT, Tracker};
#[cfg(windows)]
pub use self::windows::{CGROUP, CGROUP_ROOT, Tracker, clean_up, paths, refresh};
