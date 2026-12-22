//! macOS: the system's dynamic store, through `scutil`. The daemon adds one
//! service of its own whose DNS servers answer for given domains, or for
//! every name. The network services stay as they are, so a change of network
//! doesn't bring the old DNS back, and removing the one entry undoes
//! everything (also after a crash).

use std::net::IpAddr;

use super::LinkDns;

const KEY: &str = "State:/Network/Service/io.github.alimohammad0816.Portal/DNS";

/// `scutil` commands that set the tunnel's DNS.
fn script(cfg: &LinkDns) -> String {
    let servers: Vec<String> = cfg.servers.iter().map(ToString::to_string).collect();
    // An empty match domain matches every name.
    let everything = cfg.default_route || cfg.routing.iter().any(|d| d == ".");
    let mut domains: Vec<&str> = cfg
        .routing
        .iter()
        .chain(&cfg.search)
        .map(String::as_str)
        .filter(|d| *d != "." && is_domain(d))
        .collect();
    if everything {
        domains.insert(0, "\"\"");
    }
    let mut s = String::from("d.init\n");
    s.push_str(&format!("d.add ServerAddresses * {}\n", servers.join(" ")));
    s.push_str(&format!(
        "d.add SupplementalMatchDomains * {}\n",
        domains.join(" ")
    ));
    // Match domains double as search domains unless told not to.
    let no_search = u8::from(cfg.search.is_empty());
    s.push_str(&format!(
        "d.add SupplementalMatchDomainsNoSearch # {no_search}\nset {KEY}\nquit\n"
    ));
    s
}

/// The server pushes the search domains; keep anything that could be read
/// as another command out of the script.
fn is_domain(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// `ServerAddresses` from `show`'s output.
fn parse_servers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .skip_while(|l| !l.trim_start().starts_with("ServerAddresses"))
        .skip(1)
        .take_while(|l| !l.contains('}'))
        .filter_map(|l| l.split_once(" : ")?.1.trim().parse().ok())
        .filter(|ip: &IpAddr| !ip.is_loopback())
        .collect()
}

#[cfg(target_os = "macos")]
pub use self::system::*;

#[cfg(target_os = "macos")]
mod system {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    use anyhow::{Context, Result, ensure};
    use tracing::{debug, info, warn};

    use super::*;

    /// Held while the entry changes, so a reset and a late `configure`
    /// can't cross.
    static CHANGING: Mutex<()> = Mutex::new(());

    fn scutil(script: &str) -> Result<String> {
        let mut child = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("running scutil")?;
        child
            .stdin
            .take()
            .context("scutil stdin")?
            .write_all(script.as_bytes())?;
        let out = child.wait_with_output()?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn is_set() -> bool {
        scutil(&format!("show {KEY}\nquit\n")).is_ok_and(|o| o.contains("ServerAddresses"))
    }

    pub async fn configure(iface: &str, cfg: &LinkDns, epoch: u64) -> Result<()> {
        ensure!(!cfg.servers.is_empty(), "no DNS servers");
        let (text, shown) = (script(cfg), cfg.clone());
        let iface = iface.to_string();
        tokio::task::spawn_blocking(move || {
            let _guard = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(epoch == crate::dns::epoch(), "the connection has ended");
            let out = scutil(&text)?;
            // It always exits successfully; look whether the entry is there.
            ensure!(is_set(), "scutil: {}", out.trim());
            flush_cache();
            info!(
                "DNS for {iface}: {:?} (routing {:?})",
                shown.servers, shown.routing
            );
            Ok(())
        })
        .await?
    }

    pub fn reset() {
        let _guard = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
        if !is_set() {
            return;
        }
        if let Err(e) = scutil(&format!("remove {KEY}\nquit\n")) {
            warn!("restoring DNS: {e:#}");
        }
        flush_cache();
    }

    /// What the physical network uses. Our entry only supplements it, so
    /// this never includes the tunnel's servers.
    pub async fn system_servers(_iface: &str) -> Vec<IpAddr> {
        tokio::task::spawn_blocking(|| {
            scutil("show State:/Network/Global/DNS\nquit\n")
                .map(|o| parse_servers(&o))
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    }

    /// Make the system's resolver forget its answers.
    pub fn flush_cache() {
        for (cmd, args) in [
            ("/usr/bin/dscacheutil", &["-flushcache"][..]),
            ("/usr/bin/killall", &["-HUP", "mDNSResponder"]),
        ] {
            if let Err(e) = Command::new(cmd).args(args).output() {
                debug!("{cmd}: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(routing: &[&str], search: &[&str], default_route: bool) -> LinkDns {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        LinkDns {
            servers: vec!["10.8.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()],
            routing: own(routing),
            search: own(search),
            default_route,
        }
    }

    #[test]
    fn full_tunnel_answers_every_name() {
        let s = script(&cfg(&["."], &["corp.example", "x\nremove y"], true));
        assert!(s.contains("d.add ServerAddresses * 10.8.0.1 1.1.1.1\n"));
        assert!(s.contains("d.add SupplementalMatchDomains * \"\" corp.example\n"));
        assert!(s.contains("NoSearch # 0\n"));
        assert!(!s.contains("remove"), "pushed text can't add commands");
    }

    #[test]
    fn include_mode_answers_only_split_names() {
        let s = script(&cfg(&["ir", "example.org"], &[], false));
        assert!(s.contains("d.add SupplementalMatchDomains * ir example.org\n"));
        assert!(s.contains("NoSearch # 1\n"));
    }

    #[test]
    fn reads_the_systems_servers() {
        let text = "<dictionary> {\n  DomainName : lan\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : 127.0.0.1\n    2 : 2001:db8::1\n    3 : fe80::1%en0\n  }\n  Other : 1.2.3.4\n}\n";
        let want: Vec<IpAddr> = vec![
            "192.168.1.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        assert_eq!(parse_servers(text), want);
        assert!(parse_servers("  No such key\n").is_empty());
    }
}
