//! The few registry calls the daemon needs, all below `HKEY_LOCAL_MACHINE`.

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
use windows_sys::Win32::System::Registry::*;

use super::{message, wide};

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: open until here.
        unsafe { RegCloseKey(self.0) };
    }
}

fn check(code: u32, path: &str) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    bail!("registry ({path}): {}", message(code))
}

fn bytes(s: &[u16]) -> Vec<u8> {
    s.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Open a key for reading and writing, making it if it's missing.
pub fn create(path: &str) -> Result<Key> {
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: the name outlives the call; `key` is ours on success.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(path).as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    check(code, path)?;
    Ok(Key(key))
}

/// Names of the keys below `path`; none if it isn't there.
pub fn subkeys(path: &str) -> Vec<String> {
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: as in `create`.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(path).as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if code != 0 {
        return Vec::new();
    }
    let key = Key(key);
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: `len` is the size of the buffer.
        let code = unsafe {
            RegEnumKeyExW(
                key.0,
                i,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if code != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    out
}

/// Delete a key and everything in it; a missing one is fine.
pub fn delete(path: &str) -> Result<()> {
    // SAFETY: the name outlives the call.
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(path).as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code, path),
    }
}

impl Key {
    fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<()> {
        // SAFETY: the data is as long as the call is told.
        let code = unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        check(code, name)
    }

    pub fn set_number(&self, name: &str, n: u32) -> Result<()> {
        self.set(name, REG_DWORD, &n.to_le_bytes())
    }

    pub fn set_text(&self, name: &str, s: &str) -> Result<()> {
        self.set(name, REG_SZ, &bytes(&wide(s)))
    }

    pub fn set_list(&self, name: &str, list: &[String]) -> Result<()> {
        let mut all: Vec<u16> = list.iter().flat_map(wide).collect();
        all.push(0);
        self.set(name, REG_MULTI_SZ, &bytes(&all))
    }

    /// A text value as it's stored, with its type: `PATH` has variables in
    /// it that must stay.
    pub fn text(&self, name: &str) -> Result<Option<(String, REG_VALUE_TYPE)>> {
        let name = wide(name);
        let mut buf = vec![0u16; 1024];
        loop {
            let mut len = buf.len() as u32 * 2;
            let mut kind = 0;
            // SAFETY: `len` is the size of the buffer in bytes.
            let code = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    std::ptr::null(),
                    &mut kind,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            match code {
                ERROR_MORE_DATA => buf = vec![0; len as usize / 2 + 1],
                ERROR_FILE_NOT_FOUND => return Ok(None),
                _ => {
                    check(code, "reading a value")?;
                    let chars = &buf[..len as usize / 2];
                    let end = chars.iter().position(|c| *c == 0).unwrap_or(chars.len());
                    return Ok(Some((String::from_utf16_lossy(&chars[..end]), kind)));
                }
            }
        }
    }

    /// Store a text value with the type it had.
    pub fn set_text_as(&self, name: &str, s: &str, kind: REG_VALUE_TYPE) -> Result<()> {
        self.set(name, kind, &bytes(&wide(s)))
    }
}
