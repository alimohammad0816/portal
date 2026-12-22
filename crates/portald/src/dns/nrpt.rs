//! Windows: the name resolution policy table, which tells the system's
//! resolver which servers to ask for which names. A rule for "every name"
//! beats the DNS of all network adapters, which stay as they are, so a
//! change of network doesn't bring the old DNS back, and removing our rules
//! undoes everything (also after a crash).

/// Names in one rule.
#[cfg(windows)]
const CHUNK: usize = 25;

/// Names for the rules' `Name` value: `.` for every one, and for a domain
/// both itself and (with the dot) everything below it.
fn names(routing: &[String], default_route: bool) -> Vec<String> {
    if default_route || routing.iter().any(|d| d == ".") {
        return vec![".".into()];
    }
    routing
        .iter()
        .map(|d| d.trim_matches('.'))
        .filter(|d| is_domain(d))
        .flat_map(|d| [d.to_string(), format!(".{d}")])
        .collect()
}

/// The server pushes the search domains; keep odd ones out.
fn is_domain(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

#[cfg(windows)]
pub use self::system::*;

#[cfg(windows)]
mod system {
    use std::net::IpAddr;
    use std::sync::Mutex;

    use anyhow::{Result, ensure};
    use tracing::{debug, info, warn};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_DOMAIN, DNS_SETTING_SEARCHLIST, SetInterfaceDnsSettings,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    use super::super::LinkDns;
    use super::*;
    use crate::split::net::windows as net;
    use crate::windows::{iphlp, registry, setup, wide};

    const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    /// Rules from the network's administrator. When there are any, Windows
    /// looks at no others, so ours go next to them.
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    /// Our rules' names, numbered at the end.
    const KEY: &str = "{5b7a2b1e-7d2c-4a51-9d57-70f7a154";

    /// Held while the rules change, so a reset and a late `configure` can't
    /// cross.
    static CHANGING: Mutex<()> = Mutex::new(());

    fn ours(base: &str) -> Vec<String> {
        registry::subkeys(base)
            .into_iter()
            .filter(|k| k.to_ascii_lowercase().starts_with(KEY))
            .collect()
    }

    pub async fn configure(iface: &str, cfg: &LinkDns, epoch: u64) -> Result<()> {
        ensure!(!cfg.servers.is_empty(), "no DNS servers");
        let (cfg, iface) = (cfg.clone(), iface.to_string());
        tokio::task::spawn_blocking(move || {
            let _guard = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(epoch == crate::dns::epoch(), "the connection has ended");
            remove();
            let base = if registry::subkeys(POLICY).is_empty() {
                LOCAL
            } else {
                POLICY
            };
            let servers: Vec<String> = cfg.servers.iter().map(ToString::to_string).collect();
            let names = names(&cfg.routing, cfg.default_route);
            for (n, names) in names.chunks(CHUNK).enumerate() {
                let key = registry::create(&format!(r"{base}\{KEY}{n:04x}}}"))?;
                key.set_number("Version", 2)?;
                key.set_list("Name", names)?;
                key.set_text("GenericDNSServers", &servers.join("; "))?;
                // Use the servers above, nothing else.
                key.set_number("ConfigOptions", 8)?;
            }
            suffixes(&cfg.search);
            reread();
            info!(
                "DNS for {iface}: {:?} (routing {:?})",
                cfg.servers, cfg.routing
            );
            Ok(())
        })
        .await?
    }

    /// Remove our rules; whether there were any.
    fn remove() -> bool {
        let mut any = false;
        for base in [LOCAL, POLICY] {
            for key in ours(base) {
                any = true;
                if let Err(e) = registry::delete(&format!(r"{base}\{key}")) {
                    warn!("restoring DNS: {e:#}");
                }
            }
        }
        any
    }

    pub fn reset() {
        let _guard = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
        if remove() {
            suffixes(&[]);
            reread();
        }
    }

    /// Domains to try for short names, on the tunnel's adapter.
    fn suffixes(domains: &[String]) {
        let domains: Vec<&str> = domains
            .iter()
            .map(String::as_str)
            .filter(|d| is_domain(d))
            .collect();
        for luid in net::tunnel_luids() {
            let mut first = wide(domains.first().copied().unwrap_or(""));
            let mut list = wide(domains.join(","));
            // SAFETY: plain structures; the strings outlive the call.
            let code = unsafe {
                let mut guid = std::mem::zeroed();
                ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid);
                let mut s: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
                s.Version = DNS_INTERFACE_SETTINGS_VERSION1;
                s.Flags = u64::from(DNS_SETTING_DOMAIN | DNS_SETTING_SEARCHLIST);
                s.Domain = first.as_mut_ptr();
                s.SearchList = list.as_mut_ptr();
                SetInterfaceDnsSettings(guid, &s)
            };
            if code != 0 {
                debug!("search domains: {}", crate::windows::message(code));
            }
        }
    }

    /// The physical network's resolvers.
    pub async fn system_servers(_tunnel: &str) -> Vec<IpAddr> {
        let found = tokio::task::spawn_blocking(|| {
            let luid = net::physical_adapter()?;
            iphlp::dns_servers(luid)
                .inspect_err(|e| warn!("the network's DNS: {e:#}"))
                .ok()
        });
        found.await.ok().flatten().unwrap_or_default()
    }

    /// Have the system's resolver use the rules as they are now. Until it's
    /// told, it may go on asking the servers of a tunnel that's gone.
    fn reread() {
        if let Err(e) = setup::notify_service("Dnscache") {
            warn!("telling Windows about its DNS: {e:#}");
        }
        flush_cache();
    }

    /// Forget earlier answers.
    pub fn flush_cache() {
        if let Err(e) = setup::run("ipconfig", &["/flushdns"]) {
            debug!("flushing the DNS cache: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_domains_and_what_is_below() {
        let domains = ["corp.example".to_string(), "bad name".to_string()];
        assert_eq!(names(&domains, false), ["corp.example", ".corp.example"]);
        assert_eq!(names(&domains, true), ["."]);
        assert_eq!(names(&[".".into()], false), ["."]);
    }
}
