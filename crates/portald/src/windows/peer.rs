//! Who is on the other end of a pipe, and what they may do.

use std::os::windows::io::AsRawHandle;

use anyhow::{Context, Result, bail};
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, EqualSid, GetTokenInformation, PSID, RevertToSelf,
    SECURITY_MAX_SID_SIZE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenSessionId,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// A client of the daemon.
#[derive(Debug, Clone)]
pub struct Peer {
    /// The user, for the log.
    user: String,
    /// An administrator, also when the program runs without those rights.
    admin: bool,
    session: u32,
}

impl Peer {
    /// Administrators and whoever is logged in at the computer, also over
    /// remote desktop, may control the VPN. Programs of users who switched
    /// away or that run in the background may not.
    pub fn may_control(&self) -> bool {
        self.admin || (self.session != 0 && is_active(self.session))
    }

    /// Whoever opened the pipe. Windows vouches for it.
    pub fn of(pipe: &NamedPipeServer) -> Result<Peer> {
        /// Gives the thread its own identity back in any case.
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: undoes the call below. Going on as someone else
                // isn't an option.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }
        // SAFETY: the pipe is open and connected; the token is closed after
        // its last use.
        unsafe {
            if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
                return Err(std::io::Error::last_os_error()).context("asking who's calling");
            }
            let revert = Revert;
            let mut token: HANDLE = std::ptr::null_mut();
            let ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            let error = std::io::Error::last_os_error();
            drop(revert);
            if ok == 0 {
                return Err(error).context("opening the caller's token");
            }
            let peer = Self::from_token(token);
            CloseHandle(token);
            peer
        }
    }

    /// # Safety
    /// `token` is an open impersonation token.
    unsafe fn from_token(token: HANDLE) -> Result<Peer> {
        // SAFETY: each buffer holds the structure that was asked for.
        unsafe {
            let user = info(token, TokenUser)?;
            let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let session = info(token, TokenSessionId)?;
            let session = *session.as_ptr().cast::<u32>();
            let system = well_known(WinLocalSystemSid)?;
            let admins = well_known(WinBuiltinAdministratorsSid)?;
            let is_system = EqualSid(user, system.as_ptr() as PSID) != 0;
            Ok(Peer {
                user: text(user),
                admin: is_system || in_group(token, admins.as_ptr() as PSID)?,
                session,
            })
        }
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} in session {}", self.user, self.session)
    }
}

/// Ask a token something. The answer is aligned for any structure.
///
/// # Safety
/// `token` is open.
unsafe fn info(token: HANDLE, what: i32) -> Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe {
        GetTokenInformation(token, what, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let size = buf.len() as u32 * 8;
        if GetTokenInformation(token, what, buf.as_mut_ptr().cast(), size, &mut len) == 0 {
            return Err(std::io::Error::last_os_error()).context("reading the caller's token");
        }
        Ok(buf)
    }
}

fn well_known(kind: i32) -> Result<Vec<u64>> {
    let mut sid = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut len = sid.len() as u32 * 8;
    // SAFETY: the buffer has the largest size there is.
    let ok = unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if ok == 0 {
        bail!("no such account: {}", std::io::Error::last_os_error());
    }
    Ok(sid)
}

/// Whether the user belongs to `group`. Programs of administrators usually
/// run without those rights, and their token then lists the group as one
/// that only counts for refusing; that's still an administrator.
///
/// # Safety
/// `token` is an open impersonation token and `group` a valid SID.
unsafe fn in_group(token: HANDLE, group: PSID) -> Result<bool> {
    // SAFETY: as promised by the caller; the list is as long as it says.
    unsafe {
        let mut member = 0;
        if CheckTokenMembership(token, group, &mut member) != 0 && member != 0 {
            return Ok(true);
        }
        let groups = info(token, TokenGroups)?;
        let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        let list = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        Ok(list.iter().any(|g| EqualSid(g.Sid, group) != 0))
    }
}

/// # Safety
/// `sid` is valid.
unsafe fn text(sid: PSID) -> String {
    // SAFETY: on success the string is ours to free.
    unsafe {
        let mut s = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return "?".into();
        }
        let len = (0..).take_while(|i| *s.add(*i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
        LocalFree(s.cast());
        out
    }
}

/// Whether someone works in this session right now.
fn is_active(session: u32) -> bool {
    let mut state = std::ptr::null_mut();
    let mut len = 0;
    // SAFETY: on success the buffer holds the state and is ours to free.
    unsafe {
        let ok = WTSQuerySessionInformationW(
            std::ptr::null_mut(),
            session,
            WTSConnectState,
            &mut state,
            &mut len,
        );
        if ok == 0 || state.is_null() {
            return false;
        }
        let active = *state.cast::<i32>() == WTSActive;
        WTSFreeMemory(state.cast());
        active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_control() {
        let peer = |admin, session| Peer {
            user: "S-1-5-21-1".into(),
            admin,
            session,
        };
        assert!(peer(true, 0).may_control());
        assert!(!peer(false, 0).may_control(), "a background service");
        assert!(!peer(false, 4_000).may_control(), "no such session");
    }
}
