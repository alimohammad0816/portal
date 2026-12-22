//! DNS for the tunnel through systemd-resolved: the tunnel link gets the
//! VPN's (or the user's) servers and the `~.` routing domain, so every
//! lookup goes through the tunnel. resolved forgets the link's settings by
//! itself when the interface disappears.

use std::net::IpAddr;

use anyhow::{Context, Result};
use tracing::{info, warn};
use zbus::proxy;

use super::LinkDns;

#[proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Resolved {
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: &[(i32, Vec<u8>)]) -> zbus::Result<()>;
    fn set_link_domains(&self, ifindex: i32, domains: &[(&str, bool)]) -> zbus::Result<()>;
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::Result<()>;
    #[zbus(name = "SetLinkDNSOverTLS")]
    fn set_link_dns_over_tls(&self, ifindex: i32, mode: &str) -> zbus::Result<()>;
    #[zbus(property, name = "DNS")]
    fn dns(&self) -> zbus::Result<Vec<(i32, i32, Vec<u8>)>>;
}

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

fn ifindex(iface: &str) -> Result<i32> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .with_context(|| format!("interface {iface} not found"))?;
    Ok(text.trim().parse()?)
}

fn encode(ip: &IpAddr) -> (i32, Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
        IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
    }
}

/// `_epoch` is for macOS: here the settings live and die with the link.
pub async fn configure(iface: &str, cfg: &LinkDns, _epoch: u64) -> Result<()> {
    let idx = ifindex(iface)?;
    let conn = zbus::Connection::system().await?;
    let r = ResolvedProxy::new(&conn)
        .await
        .context("systemd-resolved isn't available")?;
    let addrs: Vec<(i32, Vec<u8>)> = cfg.servers.iter().map(encode).collect();
    r.set_link_dns(idx, &addrs)
        .await
        .context("setting tunnel DNS servers")?;
    let mut domains: Vec<(&str, bool)> = cfg.routing.iter().map(|d| (d.as_str(), true)).collect();
    domains.extend(cfg.search.iter().map(|d| (d.as_str(), false)));
    r.set_link_domains(idx, &domains)
        .await
        .context("setting tunnel DNS domains")?;
    r.set_link_default_route(idx, cfg.default_route).await?;
    // Plain DNS inside the tunnel; most VPN resolvers don't speak DoT.
    if let Err(e) = r.set_link_dns_over_tls(idx, "no").await {
        warn!("resolved: {e}");
    }
    info!(
        "DNS for {iface}: {:?} (routing {:?})",
        cfg.servers, cfg.routing
    );
    Ok(())
}

/// What the physical network uses: the resolvers configured for every link
/// except `iface`, plus the global ones. Without systemd-resolved, those in
/// `/etc/resolv.conf`.
pub async fn system_servers(iface: &str) -> Vec<IpAddr> {
    let servers = resolved_servers(iface).await;
    if !servers.is_empty() {
        return servers;
    }
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()?.parse().ok())?
        })
        .filter(|ip: &IpAddr| !ip.is_loopback())
        .collect()
}

/// Nothing to undo: resolved forgets the link's settings with the link.
pub fn reset() {}

async fn resolved_servers(iface: &str) -> Vec<IpAddr> {
    let skip = ifindex(iface).unwrap_or(-1);
    let Ok(conn) = zbus::Connection::system().await else {
        return vec![];
    };
    let Ok(r) = ResolvedProxy::new(&conn).await else {
        return vec![];
    };
    let Ok(list) = r.dns().await else {
        return vec![];
    };
    let mut out: Vec<IpAddr> = list
        .into_iter()
        .filter(|(idx, _, _)| *idx != skip)
        .filter_map(|(_, family, bytes)| decode(family, &bytes))
        .filter(|ip| !ip.is_loopback())
        .collect();
    out.dedup();
    out
}

fn decode(family: i32, bytes: &[u8]) -> Option<IpAddr> {
    match (family, bytes.len()) {
        (AF_INET, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        (AF_INET6, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_resolv_conf() {
        let text = "# comment\nnameserver 127.0.0.53\nsearch lan\nnameserver 192.168.1.1\nnameserver fd00::1\nnameserver bad\n";
        assert_eq!(
            parse_resolv_conf(text),
            vec![
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "fd00::1".parse().unwrap()
            ]
        );
    }
}
