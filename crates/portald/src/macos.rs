//! What systemd and polkit do for the daemon on Linux, launchd doesn't on
//! macOS: starting clean, deciding who may control the VPN, keeping the log
//! small.

use std::ffi::CStr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::{debug, warn};

use crate::firewall::pf::DAEMON_GID;

/// Where launchd sends our output (see the plist in packaging/macos).
const LOG: &str = "/var/log/portald.log";
const LOG_MAX: u64 = 5 * 1024 * 1024;

/// Members of this group administer the computer.
const ADMIN_GID: libc::gid_t = 80;

/// Take the group that the packet filter knows us by. Sockets carry the
/// group they were made with, so this comes before anything else.
pub fn join_group() -> Result<()> {
    // SAFETY: plain system call.
    if unsafe { libc::setgid(DAEMON_GID) } != 0 {
        return Err(std::io::Error::last_os_error()).context("taking the daemon's group");
    }
    Ok(())
}

/// Undo what a crashed run may have left: its routes and DNS. The manager
/// replaces the packet filter's rules; until then they stay, so an always-on
/// firewall has no gap.
pub fn clean_up() {
    if let Err(e) = crate::split::net::macos::remove_routes() {
        warn!("removing old split routes: {e:#}");
    }
    crate::dns::reset();
}

/// Create the folders only root may look into.
pub fn private_dirs(dirs: &[&Path]) -> Result<()> {
    for d in dirs {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .with_context(|| format!("creating {}", d.display()))?;
    }
    Ok(())
}

/// Start the log over when it gets big.
pub async fn trim_log() {
    loop {
        if std::fs::metadata(LOG).is_ok_and(|m| m.len() > LOG_MAX) {
            let r = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(LOG);
            if let Err(e) = r {
                debug!("trimming {LOG}: {e}");
            }
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Root, the user at the screen, and administrators may control the VPN.
pub fn may_control(uid: u32) -> bool {
    let at_screen = || std::fs::metadata("/dev/console").is_ok_and(|m| m.uid() == uid);
    uid == 0 || at_screen() || is_admin(uid)
}

fn is_admin(uid: u32) -> bool {
    // SAFETY: an all-zero passwd is a valid value to be filled in.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut found = std::ptr::null_mut();
    // SAFETY: the buffers outlive the use of `pw` below.
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if r != 0 || found.is_null() {
        return false;
    }
    let mut groups = [0 as libc::c_int; 256];
    let mut n = groups.len() as libc::c_int;
    // SAFETY: `pw_name` points into `buf`; `n` is the length of `groups`.
    unsafe {
        debug!("groups of {:?}", CStr::from_ptr(pw.pw_name));
        libc::getgrouplist(
            pw.pw_name,
            pw.pw_gid as libc::c_int,
            groups.as_mut_ptr(),
            &mut n,
        );
    }
    groups
        .iter()
        .take(usize::try_from(n).unwrap_or(0))
        .any(|g| *g == ADMIN_GID as libc::c_int)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_control() {
        assert!(may_control(0));
        assert!(!is_admin(4_000_000), "no such user");
        // _www, a service account.
        assert!(!is_admin(70));
    }
}
