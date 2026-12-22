//! Installed apps, for the split tunneling app picker: the shortcuts of the
//! Start menu, each resolved to the program it starts. Apps from the
//! Microsoft Store have no such shortcut.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile,
    STGM_READ,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub path: String,
    pub icon: Option<String>,
}

fn shortcuts(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            if depth > 0 {
                shortcuts(&p, depth - 1, out);
            }
        } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
            out.push(p);
        }
    }
}

fn target(link: &IShellLinkW, shortcut: &Path) -> windows::core::Result<String> {
    let mut path = [0u16; 1024];
    // SAFETY: plain COM calls; the buffer is as long as its slice.
    unsafe {
        link.cast::<IPersistFile>()?
            .Load(&HSTRING::from(shortcut), STGM_READ)?;
        link.GetPath(&mut path, std::ptr::null_mut(), 0)?;
    }
    let end = path.iter().position(|c| *c == 0).unwrap_or(path.len());
    Ok(String::from_utf16_lossy(&path[..end]))
}

/// Whether a program is worth a rule: not an uninstaller, a launcher that
/// starts the real one and leaves, or a part of Windows.
fn is_app(name: &str, path: &str) -> bool {
    let (name, path) = (name.to_lowercase(), path.to_lowercase());
    let file = path.rsplit('\\').next().unwrap_or("");
    path.ends_with(".exe")
        && !name.contains("uninstall")
        && !file.starts_with("unins")
        && file != "update.exe"
        && file != "portal-desktop.exe"
        && !path.contains(r":\windows\")
}

pub fn installed() -> Vec<InstalledApp> {
    let mut found = Vec::new();
    for base in ["ProgramData", "APPDATA"] {
        if let Some(d) = std::env::var_os(base) {
            let menu = r"Microsoft\Windows\Start Menu\Programs";
            shortcuts(&PathBuf::from(d).join(menu), 3, &mut found);
        }
    }
    // SAFETY: plain COM calls.
    let link: windows::core::Result<IShellLinkW> = unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
    };
    let Ok(link) = link else { return Vec::new() };
    let mut by_path = BTreeMap::new();
    for s in &found {
        let Some(name) = s.file_stem().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(path) = target(&link, s) else { continue };
        if is_app(name, &path) && Path::new(&path).is_file() {
            by_path
                .entry(path.to_lowercase())
                .or_insert_with(|| InstalledApp {
                    name: name.to_string(),
                    path,
                    icon: None,
                });
        }
    }
    let mut apps: Vec<InstalledApp> = by_path.into_values().collect();
    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_out_what_is_no_app() {
        assert!(is_app(
            "Firefox",
            r"C:\Program Files\Mozilla Firefox\firefox.exe"
        ));
        assert!(!is_app("Uninstall Foo", r"C:\Foo\remove.exe"));
        assert!(!is_app("Foo", r"C:\Foo\unins000.exe"));
        assert!(!is_app("Notepad", r"C:\Windows\System32\notepad.exe"));
        assert!(!is_app("Read me", r"C:\Foo\readme.txt"));
    }

    /// The real Start menu.
    #[test]
    fn reads_the_start_menu() {
        for a in installed() {
            assert!(Path::new(&a.path).is_absolute(), "{a:?}");
        }
    }
}
