//! Saved VPN passwords in Windows' Credential Manager, which encrypts them
//! with the user's sign-in. They stay on this computer.

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, FILETIME};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredEnumerateW,
    CredFree, CredReadW, CredWriteW,
};

use super::Saved;

type Result<T> = std::result::Result<T, String>;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn target(slot: &str) -> Vec<u16> {
    wide(&format!("io.github.alimohammad0816.Portal:{slot}"))
}

/// The last call's error; `None` if there was no such entry.
fn failure() -> Option<String> {
    let e = std::io::Error::last_os_error();
    (e.raw_os_error() != Some(ERROR_NOT_FOUND as i32)).then(|| format!("Credential Manager: {e}"))
}

fn read(slot: &str) -> Result<Option<Vec<u8>>> {
    let mut found: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: on success the entry is valid until freed.
    unsafe {
        if CredReadW(target(slot).as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) == 0 {
            return failure().map_or(Ok(None), Err);
        }
        let c = &*found;
        let len = c.CredentialBlobSize as usize;
        let data = if len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(c.CredentialBlob, len).to_vec()
        };
        CredFree(found.cast());
        Ok(Some(data))
    }
}

pub async fn load(slot: &str) -> Result<Option<Saved>> {
    Ok(read(slot)?.and_then(|d| serde_json::from_slice(&d).ok()))
}

pub async fn save(slot: &str, profile_name: &str, saved: &Saved) -> Result<()> {
    let mut value = serde_json::to_vec(saved).map_err(|e| e.to_string())?;
    let mut target = target(slot);
    let mut comment = wide(&format!("Portal VPN: {profile_name}"));
    let mut user = wide(&saved.username);
    let entry = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: comment.as_mut_ptr(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: value.len() as u32,
        CredentialBlob: value.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: user.as_mut_ptr(),
    };
    // SAFETY: everything the entry points to outlives the call.
    if unsafe { CredWriteW(&entry, 0) } == 0 {
        return Err(format!(
            "Credential Manager: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub async fn forget(slot: &str) -> Result<()> {
    // SAFETY: the name outlives the call.
    if unsafe { CredDeleteW(target(slot).as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        return failure().map_or(Ok(()), Err);
    }
    Ok(())
}

pub async fn has(slot: &str) -> bool {
    matches!(read(slot), Ok(Some(_)))
}

/// Remove everything Portal saved, for the uninstaller.
pub fn forget_all() {
    let mut count = 0;
    let mut found: *mut *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: on success there are `count` entries, valid until freed.
    unsafe {
        if CredEnumerateW(target("*").as_ptr(), 0, &mut count, &mut found) == 0 {
            return;
        }
        for c in std::slice::from_raw_parts(found, count as usize) {
            CredDeleteW((**c).TargetName, (**c).Type, 0);
        }
        CredFree(found.cast());
    }
}
