//! Installing app updates. The desktop app downloads the release package
//! for this system (`.deb`, `.rpm`, Arch `.pkg.tar.zst`, macOS `.pkg` or Windows `.exe`)
//! and its minisign signature as the user and hands the daemon an open file
//! descriptor (on Windows, the contents). The daemon (root) only installs packages that are signed by the release key
//! compiled into it, are named `portal`, and are newer than the running
//! version.

use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::{io::Read, os::unix::fs::OpenOptionsExt};

use anyhow::{Context, Result, bail, ensure};
use minisign_verify::{PublicKey, Signature};
use portal_core::package::{PackageFormat, is_newer};

/// Public half of the release signing key (`minisign -G`). Only packages
/// signed with the matching secret key, which lives in the GitHub Actions
/// secrets, will be installed.
const RELEASE_PUBLIC_KEY: &str = include_str!("../../../packaging/update-key.pub");

const PACKAGE_NAME: &str = "portal";
const PKG_ID: &str = "io.github.alimohammad0816.Portal";
const MAX_PACKAGE_BYTES: u64 = 200 * 1024 * 1024;

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn public_key() -> Result<PublicKey> {
    // The .pub file is "untrusted comment: ..." followed by the key line.
    let line = RELEASE_PUBLIC_KEY
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .context("release public key is missing")?;
    PublicKey::from_base64(line).map_err(|e| anyhow::anyhow!("bad release public key: {e}"))
}

/// Check `data` against a minisign signature made with the release key.
pub fn verify(data: &[u8], signature: &str) -> Result<()> {
    let sig =
        Signature::decode(signature).map_err(|e| anyhow::anyhow!("malformed signature: {e}"))?;
    public_key()?
        .verify(data, &sig, false)
        .map_err(|_| anyhow::anyhow!("the update's signature doesn't match the release key"))
}

fn run(cmd: &mut Command, what: &str) -> Result<String> {
    let out = cmd.output().with_context(|| format!("running {what}"))?;
    ensure!(
        out.status.success(),
        "the update isn't a valid package ({what} failed)"
    );
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Name and version recorded in the package file.
fn package_info(format: PackageFormat, path: &Path) -> Result<(String, String)> {
    match format {
        PackageFormat::Deb => {
            let field = |f: &str| -> Result<String> {
                Ok(run(
                    Command::new("dpkg-deb").arg("--field").arg(path).arg(f),
                    "dpkg-deb",
                )?
                .trim()
                .to_string())
            };
            Ok((field("Package")?, field("Version")?))
        }
        PackageFormat::Rpm => {
            let out = run(
                Command::new("rpm")
                    .args([
                        "-qp",
                        "--nosignature",
                        "--queryformat",
                        "%{NAME}\\n%{VERSION}\\n",
                    ])
                    .arg(path),
                "rpm",
            )?;
            let mut lines = out.lines();
            Ok((
                lines.next().unwrap_or("").trim().to_string(),
                lines.next().unwrap_or("").trim().to_string(),
            ))
        }
        PackageFormat::Arch => {
            let out = run(Command::new("pacman").arg("-Qip").arg(path), "pacman")?;
            Ok(parse_pacman_info(&out))
        }
        PackageFormat::Pkg => {
            let dir = path.with_extension("expanded");
            let _ = std::fs::remove_dir_all(&dir);
            let info = run(
                Command::new("/usr/sbin/pkgutil")
                    .arg("--expand")
                    .args([path, &dir]),
                "pkgutil",
            )
            .and_then(|_| Ok(std::fs::read_to_string(dir.join("portal.pkg/PackageInfo"))?));
            let _ = std::fs::remove_dir_all(&dir);
            Ok(parse_pkg_info(&info?))
        }
        #[cfg(windows)]
        PackageFormat::Exe => exe_info(path),
        #[cfg(not(windows))]
        PackageFormat::Exe => bail!("the update is for Windows"),
    }
}

/// Name and version from the installer's version resource.
#[cfg(windows)]
fn exe_info(path: &Path) -> Result<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };

    use crate::windows::wide;

    let file = wide(path);
    // SAFETY: the resource is copied into a buffer of the size Windows
    // asked for, and the answers point into it.
    unsafe {
        let len = GetFileVersionInfoSizeW(file.as_ptr(), std::ptr::null_mut());
        ensure!(len > 0, "the update isn't an installer of Portal");
        let mut buf = vec![0u32; (len as usize).div_ceil(4)];
        let ok = GetFileVersionInfoW(file.as_ptr(), 0, len, buf.as_mut_ptr().cast());
        ensure!(ok != 0, "the update isn't an installer of Portal");
        let query = |what: &str| {
            let mut at = std::ptr::null_mut();
            let mut n = 0;
            let ok = VerQueryValueW(buf.as_ptr().cast(), wide(what).as_ptr(), &mut at, &mut n);
            (ok != 0 && n > 0).then_some((at, n as usize))
        };
        // US English, Unicode.
        let name = query(r"\StringFileInfo\040904b0\InternalName").map(|(at, n)| {
            let chars = std::slice::from_raw_parts(at.cast::<u16>(), n);
            String::from_utf16_lossy(chars)
                .trim_end_matches('\0')
                .to_string()
        });
        let (at, _) = query(r"\").context("the update has no version")?;
        let v = &*at.cast::<VS_FIXEDFILEINFO>();
        let version = format!(
            "{}.{}.{}",
            v.dwProductVersionMS >> 16,
            v.dwProductVersionMS & 0xffff,
            v.dwProductVersionLS >> 16
        );
        Ok((name.unwrap_or_default(), version))
    }
}

/// `Name : portal` and `Version : 0.2.0-1` from `pacman -Qip`.
fn parse_pacman_info(text: &str) -> (String, String) {
    let field = |name: &str| {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim() == name)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    (field("Name"), field("Version"))
}

/// `<pkg-info identifier="…" version="0.2.0" …>` from a macOS package. Ours
/// carries the app's identifier.
fn parse_pkg_info(xml: &str) -> (String, String) {
    let tag = xml
        .split_once("<pkg-info")
        .and_then(|(_, rest)| rest.split_once('>'))
        .map_or("", |(tag, _)| tag);
    let attr = |name: &str| {
        tag.split_once(&format!(" {name}=\""))
            .and_then(|(_, rest)| rest.split_once('"'))
            .map_or("", |(v, _)| v)
            .to_string()
    };
    let name = match attr("identifier") {
        id if id == PKG_ID => PACKAGE_NAME.to_string(),
        id => id,
    };
    (name, attr("version"))
}

/// The package manager command that installs `path`.
fn installer(format: PackageFormat) -> Vec<&'static str> {
    let has = |p: &str| Path::new(p).exists();
    match format {
        PackageFormat::Deb => vec![
            "--setenv",
            "DEBIAN_FRONTEND=noninteractive",
            "/usr/bin/apt-get",
            "install",
            "-y",
            "--no-install-recommends",
        ],
        PackageFormat::Rpm if has("/usr/bin/dnf") => vec!["/usr/bin/dnf", "install", "-y"],
        PackageFormat::Rpm if has("/usr/bin/zypper") => vec![
            "/usr/bin/zypper",
            "--non-interactive",
            "install",
            "--allow-unsigned-rpm",
        ],
        PackageFormat::Rpm => vec!["/usr/bin/rpm", "-U"],
        PackageFormat::Arch => vec!["/usr/bin/pacman", "-U", "--noconfirm"],
        PackageFormat::Pkg => vec!["/usr/sbin/installer", "-target", "/", "-pkg"],
        // Runs by itself.
        PackageFormat::Exe => Vec::new(),
    }
}

/// The package behind an open file.
#[cfg(unix)]
pub fn read(mut source: std::fs::File) -> Result<Vec<u8>> {
    let meta = source.metadata()?;
    ensure!(meta.is_file(), "the update must be a regular file");
    ensure!(meta.len() <= MAX_PACKAGE_BYTES, "the update is too large");

    let mut data = Vec::with_capacity(meta.len() as usize);
    source
        .by_ref()
        .take(MAX_PACKAGE_BYTES + 1)
        .read_to_end(&mut data)?;
    Ok(data)
}

/// Verify a package and start installing it in a separate systemd unit (a
/// session of its own on macOS), so the install survives the daemon being
/// restarted by the package's own postinst script.
pub fn install(data: &[u8], signature: &str, cache_dir: &Path) -> Result<String> {
    ensure!(
        data.len() as u64 <= MAX_PACKAGE_BYTES,
        "the update is too large"
    );

    verify(data, signature)?;

    let format = PackageFormat::installed();
    std::fs::create_dir_all(cache_dir)?;
    let path: PathBuf = cache_dir.join(format!("portal-update.{}", format.extension()));
    let _ = std::fs::remove_file(&path);
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o644);
        let mut f = options
            .open(&path)
            .with_context(|| format!("writing {}", path.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    let (name, version) = match package_info(format, &path) {
        Ok(info) => info,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    if name != PACKAGE_NAME {
        let _ = std::fs::remove_file(&path);
        bail!("the update is for package `{name}`, not `{PACKAGE_NAME}`");
    }
    if !is_newer(&version, current_version()) {
        let _ = std::fs::remove_file(&path);
        bail!(
            "version {version} isn't newer than the installed {}",
            current_version()
        );
    }

    start(&installer(format), &path)?;
    Ok(version)
}

/// launchd ends the daemon together with its process group, so the
/// installer gets its own.
#[cfg(target_os = "macos")]
fn start(installer: &[&str], package: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/var/log/portald.log")?;
    let mut cmd = Command::new(installer[0]);
    cmd.args(&installer[1..])
        .arg(package)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .gid(0);
    // SAFETY: setsid is safe to call between fork and exec.
    unsafe {
        cmd.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let mut child = cmd.spawn().context("starting the installer")?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// The installer goes on when it stops this service.
#[cfg(windows)]
fn start(_installer: &[&str], package: &Path) -> Result<()> {
    crate::windows::setup::quiet(package)
        .arg("/S")
        .spawn()
        .context("starting the installer")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn start(installer: &[&str], package: &Path) -> Result<()> {
    let unit = format!(
        "portal-update-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    );
    let status = Command::new("systemd-run")
        .args([
            "--unit",
            &unit,
            "--collect",
            "--description",
            "Install Portal update",
        ])
        .args(installer)
        .arg(package)
        .status()
        .context("starting the installer")?;
    ensure!(status.success(), "couldn't start the installer");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_key_parses() {
        public_key().unwrap();
    }

    #[test]
    fn reads_pacman_package_info() {
        let text = "Name            : portal\nVersion         : 0.2.0-1\nDescription     : OpenVPN client\n";
        assert_eq!(
            parse_pacman_info(text),
            ("portal".to_string(), "0.2.0-1".to_string())
        );
    }

    #[test]
    fn reads_macos_package_info() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<pkg-info overwrite-permissions="true" relocatable="false" identifier="io.github.alimohammad0816.Portal" postinstall-action="none" version="0.2.0" format-version="2">
    <bundle-version/>
</pkg-info>"#;
        assert_eq!(
            parse_pkg_info(xml),
            ("portal".to_string(), "0.2.0".to_string())
        );
        assert_eq!(parse_pkg_info("junk"), (String::new(), String::new()));
    }

    #[test]
    fn rejects_bad_signatures() {
        assert!(verify(b"data", "not a signature").is_err());
    }

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/signed.txt");
    const FIXTURE_SIG: &str = include_str!("../tests/fixtures/signed.txt.minisig");

    #[test]
    fn accepts_files_signed_by_the_release_key() {
        verify(FIXTURE, FIXTURE_SIG).unwrap();
    }

    #[test]
    fn rejects_tampered_files() {
        let mut data = FIXTURE.to_vec();
        data[0] ^= 1;
        assert!(verify(&data, FIXTURE_SIG).is_err());
    }
}
