//! DNS for the tunnel: through systemd-resolved on Linux (`resolved`), the
//! system's dynamic store on macOS (`scutil`), and the name resolution
//! policy table on Windows (`nrpt`).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(windows, test))]
mod nrpt;
#[cfg(target_os = "linux")]
mod resolved;
#[cfg(any(target_os = "macos", test))]
mod scutil;

#[cfg(windows)]
use self::nrpt as system;
#[cfg(target_os = "linux")]
use self::resolved as system;
#[cfg(target_os = "macos")]
use self::scutil as system;

#[cfg(any(target_os = "macos", windows))]
pub use self::system::flush_cache;
pub use self::system::{configure, system_servers};

/// Counts resets. Setting DNS takes a moment and runs in the background, so
/// a disconnect can overtake it; settings from before the last reset are
/// dropped.
static EPOCH: AtomicU64 = AtomicU64::new(0);

/// Take before starting a [`configure`] in the background.
pub fn epoch() -> u64 {
    EPOCH.load(Ordering::SeqCst)
}

/// Give the system its own DNS back: the tunnel is gone, or about to go.
pub fn reset() {
    EPOCH.fetch_add(1, Ordering::SeqCst);
    system::reset();
}

/// How the tunnel link should take part in DNS.
#[derive(Debug, Clone)]
pub struct LinkDns {
    pub servers: Vec<IpAddr>,
    /// Routing domains: `.` sends every lookup here; split include mode
    /// lists only the split domains.
    pub routing: Vec<String>,
    /// Extra search domains pushed by the server.
    pub search: Vec<String>,
    /// Use this link for names no routing domain matches.
    pub default_route: bool,
}

/// DNS servers and search domains from a `PUSH_REPLY` log line, e.g.
/// `PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,...'`.
/// Understands both `dhcp-option DNS/DNS6/DOMAIN/DOMAIN-SEARCH` and the
/// OpenVPN 2.6 `dns server N address A` / `dns search-domains` options.
pub fn parse_push(line: &str) -> Option<(Vec<IpAddr>, Vec<String>)> {
    let start = line.find("PUSH_REPLY,")? + "PUSH_REPLY,".len();
    let body = line[start..].trim_end_matches(['\'', '"']);
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for opt in body.split(',') {
        let w: Vec<&str> = opt.split_whitespace().collect();
        match w.as_slice() {
            ["dhcp-option", "DNS" | "DNS6", ip, ..] => {
                if let Ok(ip) = ip.parse() {
                    servers.push(ip);
                }
            }
            [
                "dhcp-option",
                "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX",
                d,
                ..,
            ] => domains.push(d.to_string()),
            ["dns", "server", _, "address", addrs @ ..] => {
                for a in addrs {
                    // `address` may carry `ip:port` or `[ip6]:port`.
                    let a = a.trim_start_matches('[');
                    let a = a.split(']').next().unwrap_or(a);
                    let a = if a.matches(':').count() == 1 {
                        a.split(':').next().unwrap_or(a)
                    } else {
                        a
                    };
                    if let Ok(ip) = a.parse() {
                        servers.push(ip);
                    }
                }
            }
            ["dns", "search-domains", ds @ ..] => domains.extend(ds.iter().map(|d| d.to_string())),
            _ => {}
        }
    }
    servers.dedup();
    domains.dedup();
    Some((servers, domains))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dhcp_options() {
        let line = "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,dhcp-option DNS 1.1.1.1,dhcp-option DOMAIN corp.example,route-gateway 10.8.0.1,ifconfig 10.8.0.6 255.255.255.0'";
        let (s, d) = parse_push(line).unwrap();
        assert_eq!(
            s,
            vec![
                "10.8.0.1".parse::<IpAddr>().unwrap(),
                "1.1.1.1".parse().unwrap()
            ]
        );
        assert_eq!(d, vec!["corp.example"]);
    }

    #[test]
    fn parses_dns_options() {
        let line = "PUSH_REPLY,dns server 0 address 10.8.0.1 [fd00::1]:53,dns search-domains a.example b.example,peer-id 0";
        let (s, d) = parse_push(line).unwrap();
        assert_eq!(
            s,
            vec![
                "10.8.0.1".parse::<IpAddr>().unwrap(),
                "fd00::1".parse().unwrap()
            ]
        );
        assert_eq!(d, vec!["a.example", "b.example"]);
    }

    #[test]
    fn ignores_other_lines() {
        assert!(parse_push("Initialization Sequence Completed").is_none());
        assert!(
            parse_push("PUSH_REPLY,route 10.0.0.0")
                .unwrap()
                .0
                .is_empty()
        );
    }
}
