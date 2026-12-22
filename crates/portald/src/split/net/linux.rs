//! Kernel side of split tunneling: an nftables table that marks split
//! traffic, NAT so marked packets carry the right source address, and
//! policy routing that sends marked packets around (exclude) or into
//! (include) the tunnel.
//!
//! Exclude mode: OpenVPN routes everything into the tunnel as usual.
//! Marked packets look up `main` with the tunnel's routes and prefixes of
//! length 0 and 1 hidden (so only LAN routes apply), then a table whose
//! default route is the physical gateway. That table is a copy the kernel
//! drops when the link goes down, so `watch` reports route changes and
//! `sync_direct` brings it up to date. It ends in an `unreachable` route:
//! with no physical network, split traffic fails instead of slipping into
//! the tunnel. Without IPv6 on the physical network, split IPv6 traffic is
//! rejected so apps fall back to IPv4 right away.
//!
//! Include mode: OpenVPN installs no routes; marked packets look up `main`
//! without its default route, then a table whose default route is the
//! tunnel.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use portal_core::SplitMode;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::task::JoinHandle;
use tracing::debug;

use super::{Direct, Side, Spec};
use crate::firewall::LAN_V6;

pub const TABLE: &str = "portalsplit";
/// Packet mark for "goes outside the tunnel" (exclude mode).
pub const MARK_DIRECT: u32 = 0x5470;
/// Packet mark for "goes through the tunnel" (include mode).
pub const MARK_TUNNEL: u32 = 0x5471;
const RT_TABLE_DIRECT: u32 = 5470;
const RT_TABLE_TUNNEL: u32 = 5471;
const RULE_PRIORITY: u32 = 5470;
/// Interface group the tunnel is put in, so a rule can hide its routes.
const TUNNEL_GROUP: &str = "5470";
/// Wait for a burst of route changes to settle.
const SETTLE: Duration = Duration::from_millis(500);

pub fn mark(mode: SplitMode) -> u32 {
    match mode {
        SplitMode::Exclude => MARK_DIRECT,
        SplitMode::Include => MARK_TUNNEL,
    }
}

/// What the nft table needs to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSpec {
    pub mode: SplitMode,
    pub iface: String,
    /// cgroup (relative to /sys/fs/cgroup) whose processes are split.
    pub app_cgroup: Option<String>,
    /// The daemon's own cgroup, whose traffic (OpenVPN!) is never touched.
    pub daemon_cgroup: Option<String>,
    /// systemd-resolved's cgroup: it already asks the DNS proxy, and what
    /// it asks other links' servers is meant for them.
    pub resolver_cgroup: Option<String>,
    /// Send every other plain DNS lookup here (the DNS proxy), whichever
    /// server it was meant for. Without this, domain rules miss apps and
    /// systems that don't use systemd-resolved.
    pub capture_dns: Option<std::net::SocketAddrV4>,
    pub static_v4: Vec<String>,
    pub static_v6: Vec<String>,
}

fn cgroup_match(path: &str) -> String {
    let level = path.split('/').filter(|s| !s.is_empty()).count();
    format!("socket cgroupv2 level {level} \"{path}\"")
}

fn set_decl(name: &str, ty: &str, flags: &str, elements: &[String]) -> String {
    let mut s = format!("  set {name} {{\n    type {ty}\n    flags {flags}\n");
    if flags.contains("interval") {
        s.push_str("    auto-merge\n");
    }
    if !elements.is_empty() {
        s.push_str(&format!("    elements = {{ {} }}\n", elements.join(", ")));
    }
    s.push_str("  }\n");
    s
}

/// Full table, replacing any previous one.
pub fn table_script(spec: &TableSpec) -> String {
    let m = format!("{:#x}", mark(spec.mode));
    let iface = &spec.iface;
    let mut s =
        format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    s.push_str(&set_decl(
        "static4",
        "ipv4_addr",
        "interval",
        &spec.static_v4,
    ));
    s.push_str(&set_decl(
        "static6",
        "ipv6_addr",
        "interval",
        &spec.static_v6,
    ));
    s.push_str(&set_decl("dyn4", "ipv4_addr", "timeout", &[]));
    s.push_str(&set_decl("dyn6", "ipv6_addr", "timeout", &[]));

    let mut route = vec![
        // Sockets that chose a side themselves (our DNS proxy) keep it.
        "meta mark != 0 return".to_string(),
        // Stays on this machine, also when it's for one of our own addresses:
        // the resets and errors that refuse split IPv6 traffic are, and
        // carry its connection mark.
        "oifname \"lo\" return".into(),
        "ip daddr 127.0.0.0/8 return".into(),
        "ip6 daddr ::1 return".into(),
    ];
    if let Some(cg) = &spec.daemon_cgroup {
        route.push(format!("{} return", cgroup_match(cg)));
    }
    if spec.capture_dns.is_some() {
        // Goes to the DNS proxy, see `dns_out`.
        route.push("meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 return".into());
    }
    // A flow stays on the side it started on, even after a DNS entry expires.
    route.push(format!("ct mark {m} meta mark set {m}"));
    let set_mark = format!("meta mark set {m} ct mark set {m}");
    if let Some(cg) = &spec.app_cgroup {
        route.push(format!("{} {set_mark}", cgroup_match(cg)));
    }
    for (proto, set) in [
        ("ip", "static4"),
        ("ip", "dyn4"),
        ("ip6", "static6"),
        ("ip6", "dyn6"),
    ] {
        route.push(format!("{proto} daddr @{set} {set_mark}"));
    }

    // Filled by `direct_v6_script`. Runs before the packet is routed again:
    // one without a route would vanish and leave the app waiting.
    route.push(format!("meta nfproto ipv6 meta mark {m} jump direct_v6"));

    s.push_str("  chain direct_v6 {\n  }\n");
    s.push_str("  chain route_out {\n    type route hook output priority mangle; policy accept;\n");
    for r in route {
        s.push_str(&format!("    {r}\n"));
    }
    s.push_str("  }\n");

    if let Some(to) = spec.capture_dns {
        s.push_str("  chain dns_out {\n    type nat hook output priority -100; policy accept;\n    ip daddr 127.0.0.0/8 return\n");
        for cg in [&spec.daemon_cgroup, &spec.resolver_cgroup]
            .into_iter()
            .flatten()
        {
            s.push_str(&format!("    {} return\n", cgroup_match(cg)));
        }
        s.push_str(&format!(
            "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {to}\n  }}\n"
        ));
    }
    // Sockets pick their source address before we mark them, so rewrite it
    // for the interface the packet really leaves on.
    let nat = match spec.mode {
        SplitMode::Exclude => format!("meta mark {m} oifname != \"{iface}\" masquerade"),
        SplitMode::Include => format!("meta mark {m} oifname \"{iface}\" masquerade"),
    };
    s.push_str(&format!(
        "  chain nat_out {{\n    type nat hook postrouting priority srcnat; policy accept;\n    {nat}\n  }}\n}}\n"
    ));
    s
}

/// Replace just the static sets (rules changed while connected). Dynamic
/// DNS entries stay; those of removed domains go through `forget_dynamic`.
pub fn static_sets_script(v4: &[String], v6: &[String]) -> String {
    let mut s = format!("flush set inet {TABLE} static4\nflush set inet {TABLE} static6\n");
    if !v4.is_empty() {
        s.push_str(&format!(
            "add element inet {TABLE} static4 {{ {} }}\n",
            v4.join(", ")
        ));
    }
    if !v6.is_empty() {
        s.push_str(&format!(
            "add element inet {TABLE} static6 {{ {} }}\n",
            v6.join(", ")
        ));
    }
    s
}

/// Whether split IPv6 traffic can leave directly. If not, it's rejected:
/// otherwise it would use the tunnel, the only IPv6 route there is.
pub fn direct_v6_script(available: bool) -> String {
    let mut s = format!("flush chain inet {TABLE} direct_v6\n");
    if !available {
        // TCP gets a reset: an ICMP error sent while the app is still
        // inside `connect` is lost, and the next try is a second later.
        for (proto, how) in [
            ("meta l4proto tcp ", "tcp reset"),
            ("", "icmpx type admin-prohibited"),
        ] {
            s.push_str(&format!(
                "add rule inet {TABLE} direct_v6 {proto}ip6 daddr != {{ ::1, {LAN_V6} }} reject with {how}\n"
            ));
        }
    }
    s
}

/// Add resolved addresses with a lifetime, or restart it for those already
/// there. Kernels before 6.12 ignore the new timeout of an element that
/// exists, so each is deleted first (and added before that, because
/// deleting a missing one fails). It's all one transaction, so packets
/// never see the set without them.
pub fn dynamic_script(entries: &[(IpAddr, u32)]) -> String {
    // Each address once, or deleting it would fail the second time.
    let mut longest: BTreeMap<IpAddr, u32> = BTreeMap::new();
    for (ip, secs) in entries {
        let slot = longest.entry(*ip).or_insert(*secs);
        *slot = (*slot).max(*secs);
    }
    let mut s = String::new();
    for (set, v6) in [("dyn4", false), ("dyn6", true)] {
        let of_family = || longest.iter().filter(|(ip, _)| ip.is_ipv6() == v6);
        let ips: Vec<String> = of_family().map(|(ip, _)| ip.to_string()).collect();
        if ips.is_empty() {
            continue;
        }
        let ips = ips.join(", ");
        let timed: Vec<String> = of_family()
            .map(|(ip, secs)| format!("{ip} timeout {secs}s"))
            .collect();
        s.push_str(&format!(
            "add element inet {TABLE} {set} {{ {ips} }}\ndelete element inet {TABLE} {set} {{ {ips} }}\nadd element inet {TABLE} {set} {{ {} }}\n",
            timed.join(", ")
        ));
    }
    s
}

/// Remove addresses learned for domains that are no longer split.
pub fn forget_script(ips: &[IpAddr]) -> String {
    let mut s = String::new();
    for (set, v6) in [("dyn4", false), ("dyn6", true)] {
        let els: Vec<String> = ips
            .iter()
            .filter(|ip| ip.is_ipv6() == v6)
            .map(IpAddr::to_string)
            .collect();
        if !els.is_empty() {
            s.push_str(&format!(
                "delete element inet {TABLE} {set} {{ {} }}\n",
                els.join(", ")
            ));
        }
    }
    s
}

/// `forget_script`, tolerating addresses whose timeout already ran out in
/// the kernel (deleting a missing element fails the whole batch).
pub fn forget_dynamic(ips: &[IpAddr]) {
    if ips.is_empty() || run_nft(&forget_script(ips)).is_ok() {
        return;
    }
    for ip in ips {
        let _ = run_nft(&forget_script(std::slice::from_ref(ip)));
    }
}

pub fn delete_table_script() -> String {
    format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\n")
}

pub fn run_nft(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running nft")?;
    child
        .stdin
        .take()
        .context("nft stdin")?
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("nft: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Load the table and the routes for a fresh connection. On failure, call
/// [`stop`] to clean up what was already done.
pub fn start(spec: &Spec) -> Result<Direct> {
    let table = TableSpec {
        mode: spec.mode,
        iface: spec.iface.clone(),
        app_cgroup: Some(crate::split::apps::CGROUP.into()),
        daemon_cgroup: spec.daemon_cgroup.clone(),
        // Asked for now: nft refuses a cgroup that doesn't exist.
        resolver_cgroup: crate::firewall::resolver_cgroup(),
        capture_dns: spec.capture_dns,
        static_v4: spec.static_v4.clone(),
        static_v6: spec.static_v6.clone(),
    };
    run_nft(&table_script(&table))?;
    let direct = setup_routing(spec.mode, &spec.iface, spec.server)?;
    if spec.mode == SplitMode::Exclude {
        set_direct_v6(direct.v6)?;
    }
    Ok(direct)
}

/// Remove the table, the rules and the routes.
pub fn stop() -> Result<()> {
    let r = run_nft(&delete_table_script());
    clear_routing();
    r
}

/// Replace the listed networks while connected.
pub fn set_static(v4: &[String], v6: &[String]) -> Result<()> {
    run_nft(&static_sets_script(v4, v6))
}

/// Split these addresses for so many seconds.
pub fn add_dynamic(entries: &[(IpAddr, u32)]) -> Result<()> {
    run_nft(&dynamic_script(entries))
}

/// Tell the rules whether split IPv6 traffic can leave directly.
pub fn set_direct_v6(available: bool) -> Result<()> {
    run_nft(&direct_v6_script(available))
}

/// All of 127.0.0.0/8 works without asking.
pub fn claim_loopback(_ip: IpAddr) -> Result<()> {
    Ok(())
}

/// Send a socket's traffic out on `side`, whatever the rules say about its
/// destination.
pub fn prepare_socket(socket: &socket2::Socket, _target: IpAddr, side: Side) -> Result<()> {
    let mark = match side {
        Side::Default => return Ok(()),
        Side::Direct => MARK_DIRECT,
        Side::Tunnel => MARK_TUNNEL,
    };
    socket.set_mark(mark).context("setting SO_MARK")
}

// ---------------------------------------------------------------- routing --

fn ip(args: &[&str]) -> Result<String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .context("running ip")?;
    if !out.status.success() {
        bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Deserialize)]
struct AddrJson {
    #[serde(default)]
    addr_info: Vec<AddrInfo>,
}

#[derive(Deserialize)]
struct AddrInfo {
    #[serde(default)]
    local: Option<String>,
}

/// Addresses assigned to an interface.
pub fn iface_addrs(iface: &str) -> Result<std::collections::HashSet<IpAddr>> {
    let links: Vec<AddrJson> = serde_json::from_str(&ip(&["-j", "addr", "show", "dev", iface])?)?;
    Ok(links
        .iter()
        .flat_map(|l| &l.addr_info)
        .filter_map(|a| a.local.as_deref()?.parse().ok())
        .collect())
}

#[derive(Deserialize)]
struct RouteJson {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    dev: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
    /// Set instead of `gateway` and `dev` for multipath routes.
    #[serde(default)]
    nexthops: Vec<HopJson>,
}

#[derive(Deserialize)]
struct HopJson {
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    dev: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
}

/// A way out of this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hop {
    via: Option<String>,
    dev: String,
}

/// Usable next hops in `ip -j route` output, best route first.
fn parse_hops(json: &str) -> Vec<Hop> {
    let up = |flags: &[String]| !flags.iter().any(|f| f == "dead" || f == "linkdown");
    let routes: Vec<RouteJson> = serde_json::from_str(json).unwrap_or_default();
    routes
        .into_iter()
        .filter(|r| r.kind.as_deref().is_none_or(|k| k == "unicast"))
        .flat_map(|r| {
            let mut hops = r.nexthops;
            hops.push(HopJson {
                gateway: r.gateway,
                dev: r.dev,
                flags: r.flags,
            });
            hops
        })
        .filter(|h| up(&h.flags))
        .filter_map(|h| {
            Some(Hop {
                via: h.gateway,
                dev: h.dev?,
            })
        })
        .collect()
}

/// The physical path to the internet, if there is one: the one the VPN
/// server is reached through while that's still a default route (OpenVPN
/// pins the server's route, which outlives a change of network), otherwise
/// the best default route that doesn't use the tunnel.
fn physical(family: &str, tunnel: &str, server: Option<IpAddr>) -> Option<Hop> {
    let hops = |args: &[&str]| {
        let args = [&[family, "-j", "route"], args].concat();
        let mut hops = parse_hops(&ip(&args).unwrap_or_default());
        hops.retain(|h| h.dev != tunnel);
        hops
    };
    let defaults = hops(&["show", "default"]);
    let to_server = server
        .filter(|s| s.is_ipv6() == (family == "-6"))
        .and_then(|s| hops(&["get", &s.to_string()]).into_iter().next());
    match to_server {
        Some(h) if defaults.is_empty() || defaults.contains(&h) => Some(h),
        _ => defaults.into_iter().next(),
    }
}

fn set_default(family: &str, table: u32, hop: &Hop) -> Result<()> {
    let t = table.to_string();
    let mut args = vec![family, "route", "replace", "default"];
    if let Some(gw) = &hop.via {
        args.extend(["via", gw.as_str()]);
    }
    args.extend(["dev", hop.dev.as_str(), "table", t.as_str()]);
    ip(&args).map(|_| ())
}

/// Point the direct table's default routes at the physical network as it
/// is now. Only touches what differs, so it settles when called for the
/// route changes it causes itself.
pub fn sync_direct(tunnel: &str, server: Option<IpAddr>) -> Result<Direct> {
    let table = RT_TABLE_DIRECT.to_string();
    let mut found = [false; 2];
    for (family, found) in ["-4", "-6"].into_iter().zip(&mut found) {
        let want = physical(family, tunnel, server);
        *found = want.is_some();
        // Fails when the table is empty.
        let have = ip(&[family, "-j", "route", "show", "default", "table", &table])
            .map(|out| parse_hops(&out))
            .unwrap_or_default();
        match &want {
            Some(hop) if have != [hop.clone()] => {
                debug!("split: direct route {family}: {hop:?}");
                if family == "-6" {
                    // `replace` adds a second path to an IPv6 route.
                    drop_defaults(family, &table, have.len());
                }
                set_default(family, RT_TABLE_DIRECT, hop)?;
            }
            None => drop_defaults(family, &table, have.len()),
            _ => {}
        }
    }
    let [v4, v6] = found;
    Ok(Direct { v4, v6 })
}

/// Delete the `n` default routes of `table`, keeping the `unreachable` one.
fn drop_defaults(family: &str, table: &str, n: usize) {
    for _ in 0..n {
        let _ = ip(&[family, "route", "del", "unicast", "default", "table", table]);
    }
}

/// Call `changed` whenever routes change, once per burst.
pub fn watch(changed: impl Fn() + Send + 'static) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let child = tokio::process::Command::new("ip")
                .args(["monitor", "route"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn();
            if let Ok(mut child) = child
                && let Some(out) = child.stdout.take()
            {
                // Catch what changed before the monitor was listening.
                tokio::time::sleep(SETTLE).await;
                changed();
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(_)) = lines.next_line().await {
                    let until = tokio::time::Instant::now() + SETTLE;
                    while let Ok(Ok(Some(_))) =
                        tokio::time::timeout_at(until, lines.next_line()).await
                    {
                    }
                    changed();
                }
            }
            debug!("ip monitor ended, starting it again");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
}

/// `hide` adds conditions for ignoring routes of `main`.
fn add_rules(family: &str, mark: u32, hide: &[&str], table: u32) -> Result<()> {
    let m = format!("{mark:#x}");
    let p1 = RULE_PRIORITY.to_string();
    let p2 = (RULE_PRIORITY + 1).to_string();
    let t = table.to_string();
    let main = [
        family, "rule", "add", "priority", &p1, "fwmark", &m, "lookup", "main",
    ];
    ip(&[&main, hide].concat())?;
    ip(&[
        family, "rule", "add", "priority", &p2, "fwmark", &m, "lookup", &t,
    ])?;
    Ok(())
}

/// Remove our rules and tables (both modes, both families). Errors are
/// expected when something isn't there.
pub fn clear_routing() {
    for family in ["-4", "-6"] {
        for prio in [RULE_PRIORITY, RULE_PRIORITY + 1] {
            let p = prio.to_string();
            while ip(&[family, "rule", "del", "priority", &p]).is_ok() {}
        }
        for table in [RT_TABLE_DIRECT, RT_TABLE_TUNNEL] {
            let _ = ip(&[family, "route", "flush", "table", &table.to_string()]);
        }
    }
}

/// Install routing for `mode`. `server` is the VPN server's address, whose
/// route OpenVPN pins to the physical gateway.
pub fn setup_routing(mode: SplitMode, iface: &str, server: Option<IpAddr>) -> Result<Direct> {
    clear_routing();
    // Let marked packets pass reverse-path checks with their real source.
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1");
    match mode {
        SplitMode::Exclude => {
            ip(&["link", "set", "dev", iface, "group", TUNNEL_GROUP])?;
            let direct = sync_direct(iface, server)?;
            if !direct.v4 {
                bail!("couldn't find the physical network's gateway");
            }
            let table = RT_TABLE_DIRECT.to_string();
            for family in ["-4", "-6"] {
                let set = || -> Result<()> {
                    ip(&[
                        family,
                        "route",
                        "replace",
                        "unreachable",
                        "default",
                        "metric",
                        "4294967295",
                        "table",
                        &table,
                    ])?;
                    let hide = [
                        "suppress_prefixlength",
                        "1",
                        "suppress_ifgroup",
                        TUNNEL_GROUP,
                    ];
                    add_rules(family, MARK_DIRECT, &hide, RT_TABLE_DIRECT)
                };
                match set() {
                    // IPv6 may be turned off altogether.
                    Err(e) if family == "-6" => debug!("split: no IPv6 routing: {e:#}"),
                    r => r?,
                }
            }
            Ok(direct)
        }
        SplitMode::Include => {
            let tunnel = Hop {
                via: None,
                dev: iface.into(),
            };
            let hide = ["suppress_prefixlength", "0"];
            set_default("-4", RT_TABLE_TUNNEL, &tunnel)?;
            add_rules("-4", MARK_TUNNEL, &hide, RT_TABLE_TUNNEL)?;
            if set_default("-6", RT_TABLE_TUNNEL, &tunnel).is_ok() {
                add_rules("-6", MARK_TUNNEL, &hide, RT_TABLE_TUNNEL)?;
            }
            Ok(Direct { v4: true, v6: true })
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn spec(mode: SplitMode) -> TableSpec {
        TableSpec {
            mode,
            iface: "portal0".into(),
            app_cgroup: Some("portal-split".into()),
            daemon_cgroup: Some("system.slice/portald.service".into()),
            resolver_cgroup: None,
            capture_dns: None,
            static_v4: vec!["5.0.0.0/8".into(), "1.2.3.4".into()],
            static_v6: vec![],
        }
    }

    #[test]
    fn exclude_table() {
        let s = table_script(&spec(SplitMode::Exclude));
        assert!(s.contains("elements = { 5.0.0.0/8, 1.2.3.4 }"));
        assert!(s.contains(
            "socket cgroupv2 level 1 \"portal-split\" meta mark set 0x5470 ct mark set 0x5470"
        ));
        assert!(s.contains("socket cgroupv2 level 2 \"system.slice/portald.service\" return"));
        assert!(s.contains("ip daddr @dyn4 meta mark set 0x5470"));
        assert!(s.contains("meta mark 0x5470 oifname != \"portal0\" masquerade"));
        let daemon = s.find("portald.service").unwrap();
        let apps = s.find("portal-split\" meta mark").unwrap();
        assert!(daemon < apps, "the daemon (and OpenVPN) is never split");
    }

    #[test]
    fn include_table() {
        let s = table_script(&spec(SplitMode::Include));
        assert!(s.contains("meta mark 0x5471 oifname \"portal0\" masquerade"));
    }

    #[test]
    fn set_updates() {
        let s = static_sets_script(&["10.0.0.0/8".into()], &[]);
        assert_eq!(
            s,
            "flush set inet portalsplit static4\nflush set inet portalsplit static6\nadd element inet portalsplit static4 { 10.0.0.0/8 }\n"
        );
        let d = dynamic_script(&[
            ("1.2.3.4".parse().unwrap(), 300),
            ("::1".parse().unwrap(), 60),
        ]);
        assert!(d.contains("add element inet portalsplit dyn4 { 1.2.3.4 timeout 300s }"));
        assert!(d.contains("add element inet portalsplit dyn6 { ::1 timeout 60s }"));
    }

    #[test]
    fn forget_script_by_family() {
        let f = forget_script(&[
            "1.2.3.4".parse().unwrap(),
            "5.6.7.8".parse().unwrap(),
            "::1".parse().unwrap(),
        ]);
        assert!(f.contains("delete element inet portalsplit dyn4 { 1.2.3.4, 5.6.7.8 }"));
        assert!(f.contains("delete element inet portalsplit dyn6 { ::1 }"));
        assert!(forget_script(&[]).is_empty());
    }

    pub fn sh(cmd: &str) -> String {
        let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
        assert!(
            out.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn tx(dev: &str) -> u64 {
        let out = sh(&format!("ip -s -j link show dev {dev}"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        v[0]["stats64"]["tx"]["packets"].as_u64().unwrap()
    }

    /// Send a UDP packet and report which interface it left on.
    pub fn leaves_via(dest: &str) -> &'static str {
        let (e, t) = (tx("eth0"), tx("portal0"));
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let _ = sock.send_to(b"x", (dest, 9));
        match (tx("eth0") > e, tx("portal0") > t) {
            (true, false) => "eth0",
            (false, true) => "portal0",
            other => panic!("{dest}: unexpected {other:?}"),
        }
    }

    /// Fake network: eth0 is the physical link with a LAN and a gateway,
    /// portal0 is the VPN.
    pub fn fake_network(def1: bool) {
        // Tests share the namespace when run one after another.
        let _ = Command::new("sh")
            .args(["-c", "ip link del eth0; ip link del portal0"])
            .output();
        clear_routing();
        let _ = run_nft(&delete_table_script());
        sh("ip link set lo up
            ip link add eth0 type dummy && ip addr add 192.168.1.50/24 dev eth0 && ip link set eth0 up
            ip route add default via 192.168.1.1 dev eth0
            ip link add portal0 type dummy && ip addr add 10.8.0.6/24 dev portal0 && ip link set portal0 up
            ip neigh add 192.168.1.1 lladdr 02:00:00:00:00:01 dev eth0");
        if def1 {
            sh(
                "ip route add 0.0.0.0/1 dev portal0 && ip route add 128.0.0.0/1 dev portal0
                ip route add 203.0.113.1/32 via 192.168.1.1 dev eth0",
            );
        }
    }

    /// Real routing and nftables in a throwaway network namespace. Needs
    /// root there: `unshare -rn cargo test -p portald -- --ignored --test-threads=1 net::tests::netns`.
    #[test]
    #[ignore]
    fn netns_exclude_mode_routes_split_traffic_outside() {
        fake_network(true);
        let spec = TableSpec {
            daemon_cgroup: None,
            app_cgroup: None,
            ..spec(SplitMode::Exclude)
        };
        run_nft(&table_script(&spec)).unwrap();
        setup_routing(
            SplitMode::Exclude,
            "portal0",
            Some("203.0.113.1".parse().unwrap()),
        )
        .unwrap();

        assert_eq!(
            leaves_via("8.8.8.8"),
            "portal0",
            "normal traffic uses the VPN"
        );
        assert_eq!(
            leaves_via("5.1.2.3"),
            "eth0",
            "listed network goes around it"
        );
        assert_eq!(
            leaves_via("1.2.3.4"),
            "eth0",
            "listed address goes around it"
        );
        run_nft(&dynamic_script(&[("9.9.9.9".parse().unwrap(), 60)])).unwrap();
        assert_eq!(
            leaves_via("9.9.9.9"),
            "eth0",
            "addresses from split DNS go around it"
        );
        // 7.7.7.7 was never added: the batch fails and each is retried alone.
        forget_dynamic(&["9.9.9.9".parse().unwrap(), "7.7.7.7".parse().unwrap()]);
        assert_eq!(
            leaves_via("9.9.9.9"),
            "portal0",
            "addresses of removed domains go back into the tunnel"
        );
        run_nft(&static_sets_script(&[], &[])).unwrap();
        assert_eq!(leaves_via("5.1.2.3"), "portal0", "rule changes apply live");
        assert!(sh("nft list table inet portalsplit").contains("masquerade"));

        clear_routing();
        run_nft(&delete_table_script()).unwrap();
        assert_eq!(leaves_via("9.9.9.9"), "portal0");
    }

    #[test]
    #[ignore]
    fn netns_include_mode_routes_only_split_traffic_inside() {
        fake_network(false);
        let spec = TableSpec {
            daemon_cgroup: None,
            app_cgroup: None,
            ..spec(SplitMode::Include)
        };
        run_nft(&table_script(&spec)).unwrap();
        setup_routing(SplitMode::Include, "portal0", None).unwrap();

        assert_eq!(
            leaves_via("8.8.8.8"),
            "eth0",
            "normal traffic stays outside"
        );
        assert_eq!(
            leaves_via("5.1.2.3"),
            "portal0",
            "listed network uses the VPN"
        );
        assert_eq!(leaves_via("192.168.1.9"), "eth0", "the LAN stays local");
        clear_routing();
    }

    /// A lookup for a split domain through the DNS proxy puts its address
    /// in the nft set, so the very next packet goes around the tunnel.
    #[tokio::test]
    #[ignore]
    async fn netns_split_dns_routes_looked_up_names_outside() {
        use crate::split::dnsmsg::tests::{answer, query};
        use crate::split::dnsproxy::{Proxy, ProxyConfig, Sink};
        use portal_core::split::{DomainList, Rule};

        fake_network(true);
        let spec = TableSpec {
            daemon_cgroup: None,
            app_cgroup: None,
            static_v4: vec![],
            ..spec(SplitMode::Exclude)
        };
        run_nft(&table_script(&spec)).unwrap();
        setup_routing(
            SplitMode::Exclude,
            "portal0",
            Some("203.0.113.1".parse().unwrap()),
        )
        .unwrap();

        let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            loop {
                let (n, from) = up.recv_from(&mut buf).await.unwrap();
                let ip = if crate::split::dnsmsg::question_name(&buf[..n])
                    .unwrap()
                    .ends_with(".ir")
                {
                    [2, 144, 1, 1]
                } else {
                    [8, 8, 4, 4]
                };
                up.send_to(&answer(&buf[..n], &[ip], 60), from)
                    .await
                    .unwrap();
            }
        });
        let cfg = ProxyConfig {
            mode: Some(SplitMode::Exclude),
            filter: std::sync::Arc::default(),
            domains: DomainList::new(&[Rule::parse("*.ir").unwrap()]),
            vpn: vec!["127.0.0.1".parse().unwrap()],
            direct: vec![],
            direct_v6: true,
            upstream_port: port,
        };
        let proxy = Proxy::start(
            "127.0.0.153:0".parse().unwrap(),
            cfg,
            Sink::System,
            Default::default(),
        )
        .unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(proxy.addr).await.unwrap();
        let mut buf = vec![0u8; 512];

        assert_eq!(leaves_via("2.144.1.1"), "portal0", "before the lookup");
        client.send(&query(1, "www.snapp.ir")).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        assert_eq!(leaves_via("2.144.1.1"), "eth0", "right after the lookup");
        assert!(sh("nft list set inet portalsplit dyn4").contains("2.144.1.1"));

        client.send(&query(2, "www.google.com")).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        assert_eq!(
            leaves_via("8.8.4.4"),
            "portal0",
            "other names stay in the tunnel"
        );
        proxy.stop();
        clear_routing();
    }

    /// Which interface an IPv6 packet to `dest` leaves on, or the error the
    /// app gets.
    fn leaves_via_v6(dest: &str) -> String {
        let (e, t) = (tx("eth0"), tx("portal0"));
        let sock = std::net::UdpSocket::bind("[::]:0").unwrap();
        sock.connect((dest, 9)).unwrap();
        let _ = sock.send(b"x");
        // The rejection comes back as an ICMP error on the socket.
        sock.set_nonblocking(true).unwrap();
        let err = sock.recv(&mut [0; 8]).unwrap_err();
        match (tx("eth0") > e, tx("portal0") > t) {
            (true, false) => "eth0".into(),
            (false, true) => "portal0".into(),
            (false, false) if err.kind() != std::io::ErrorKind::WouldBlock => "rejected".into(),
            other => panic!("{dest}: unexpected {other:?} ({err})"),
        }
    }

    fn exclude(spec: TableSpec) -> Direct {
        run_nft(&table_script(&spec)).unwrap();
        let direct = setup_routing(
            SplitMode::Exclude,
            "portal0",
            Some("203.0.113.1".parse().unwrap()),
        )
        .unwrap();
        run_nft(&direct_v6_script(direct.v6)).unwrap();
        direct
    }

    fn bare(mode: SplitMode) -> TableSpec {
        TableSpec {
            daemon_cgroup: None,
            app_cgroup: None,
            ..spec(mode)
        }
    }

    /// The link going down empties the direct table; split traffic must not
    /// end up in the tunnel, neither meanwhile nor afterwards.
    #[test]
    #[ignore]
    fn netns_split_survives_network_changes() {
        fake_network(true);
        let server = Some("203.0.113.1".parse().unwrap());
        assert_eq!(
            exclude(bare(SplitMode::Exclude)),
            Direct {
                v4: true,
                v6: false
            }
        );
        assert_eq!(leaves_via("1.2.3.4"), "eth0");

        sh("ip link set eth0 down");
        let before = tx("portal0");
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let _ = sock.send_to(b"x", ("1.2.3.4", 9));
        assert_eq!(
            tx("portal0"),
            before,
            "nothing leaks while the link is down"
        );
        assert!(!sync_direct("portal0", server).unwrap().v4);

        // Back, on a network with another gateway.
        sh(
            "ip link set eth0 up && ip route add default via 192.168.1.254 dev eth0
            ip neigh replace 192.168.1.254 lladdr 02:00:00:00:00:02 dev eth0",
        );
        assert!(sync_direct("portal0", server).unwrap().v4);
        assert_eq!(leaves_via("1.2.3.4"), "eth0");
        assert!(sh("ip route show table 5470").contains("192.168.1.254"));
        assert_eq!(leaves_via("8.8.8.8"), "portal0");
        clear_routing();
    }

    /// Servers may push more specific routes than `0/1`.
    #[test]
    #[ignore]
    fn netns_split_ignores_the_tunnels_specific_routes() {
        fake_network(true);
        sh("ip route add 1.2.0.0/16 dev portal0");
        exclude(bare(SplitMode::Exclude));
        assert_eq!(leaves_via("1.2.3.4"), "eth0");
        assert_eq!(leaves_via("1.2.9.9"), "portal0", "not listed");
        assert_eq!(leaves_via("192.168.1.9"), "eth0", "the LAN stays local");
        clear_routing();
    }

    #[test]
    #[ignore]
    fn netns_split_ipv6_never_uses_the_tunnel() {
        fake_network(true);
        // What OpenVPN sets up for `redirect-gateway ipv6`.
        sh("ip -6 addr add 2001:db8:8::6/64 dev portal0 nodad
            ip -6 route add 2000::/3 dev portal0 metric 200");
        let listed = TableSpec {
            static_v6: vec!["2606:4700::/32".into()],
            ..bare(SplitMode::Exclude)
        };
        assert!(!exclude(listed).v6);
        assert_eq!(leaves_via_v6("2001:db8::1"), "portal0", "normal traffic");
        assert_eq!(
            leaves_via_v6("2606:4700::1"),
            "rejected",
            "the physical network has no IPv6"
        );
        let started = std::time::Instant::now();
        std::net::TcpStream::connect_timeout(
            &"[2606:4700::1]:443".parse().unwrap(),
            Duration::from_secs(3),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "apps can fall back to IPv4 right away"
        );

        // The network gets IPv6 later (a router advertisement).
        sh("ip -6 addr add 2001:db8:1::5/64 dev eth0 nodad
            ip -6 route add default via 2001:db8:1::1 dev eth0
            ip neigh add 2001:db8:1::1 lladdr 02:00:00:00:00:01 dev eth0");
        assert!(sync_direct("portal0", None).unwrap().v6);
        run_nft(&direct_v6_script(true)).unwrap();
        assert_eq!(leaves_via_v6("2606:4700::1"), "eth0");
        assert_eq!(leaves_via_v6("2001:db8::1"), "portal0");
        clear_routing();
    }

    #[test]
    #[ignore]
    fn netns_dynamic_entries_restart_their_timeout() {
        fake_network(true);
        run_nft(&table_script(&bare(SplitMode::Exclude))).unwrap();
        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        run_nft(&dynamic_script(&[(ip, 100)])).unwrap();
        // The same address twice, as names sharing a server give.
        run_nft(&dynamic_script(&[(ip, 5000), (ip, 300)])).unwrap();
        let set = sh("nft list set inet portalsplit dyn4");
        assert!(set.contains("timeout 1h23m20s"), "{set}");
    }

    /// Systems (and apps) that ask some DNS server directly instead of
    /// systemd-resolved still go through the split DNS proxy, also with the
    /// DNS leak guard on.
    #[tokio::test]
    #[ignore]
    async fn netns_direct_dns_lookups_reach_the_proxy() {
        use crate::split::dnsmsg::{self, tests as msg};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fake_network(true);
        let udp = tokio::net::UdpSocket::bind("127.0.0.153:53").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.153:53")
            .await
            .unwrap();
        exclude(TableSpec {
            capture_dns: Some("127.0.0.153:53".parse().unwrap()),
            resolver_cgroup: crate::firewall::resolver_cgroup(),
            ..bare(SplitMode::Exclude)
        });
        run_nft(&crate::firewall::nft::ruleset(&crate::firewall::Plan {
            block: true,
            connected: true,
            dns_guard: true,
            iface: "portal0".into(),
            split: Some(SplitMode::Exclude),
            ..Default::default()
        }))
        .unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let r = msg::answer(&buf[..n], &[[2, 144, 1, 1]], 60);
                udp.send_to(&r, from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut c, _) = tcp.accept().await.unwrap();
                c.write_all(b"proxy").await.unwrap();
            }
        });
        // A public resolver, the router, and one that's split itself.
        for server in ["8.8.8.8:53", "192.168.1.1:53", "1.2.3.4:53"] {
            let wait = Duration::from_secs(2);
            let c = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
            c.connect(server).await.unwrap();
            c.send(&msg::query(1, "snapp.ir")).await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = tokio::time::timeout(wait, c.recv(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{server}: no answer"))
                .unwrap();
            assert_eq!(dnsmsg::answer_addresses(&buf[..n]).len(), 1, "{server}");

            let mut c = tokio::time::timeout(wait, tokio::net::TcpStream::connect(server))
                .await
                .unwrap_or_else(|_| panic!("{server}: no TCP answer"))
                .unwrap();
            let mut hello = [0u8; 5];
            c.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"proxy");
        }
        run_nft("delete table inet portal\n").unwrap();
        run_nft(&delete_table_script()).unwrap();
        clear_routing();
    }

    /// Route changes are reported once per burst.
    #[tokio::test]
    #[ignore]
    async fn netns_watch_reports_route_changes() {
        fake_network(true);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let w = watch(move || {
            let _ = tx.send(());
        });
        let wait = Duration::from_secs(3);
        tokio::time::timeout(wait, rx.recv()).await.unwrap();
        sh("ip route add 100.64.0.0/16 dev eth0; ip route del 100.64.0.0/16 dev eth0");
        tokio::time::timeout(wait, rx.recv()).await.unwrap();
        tokio::time::sleep(SETTLE * 2).await;
        assert!(rx.try_recv().is_err());
        w.abort();
    }

    #[test]
    fn parses_routes() {
        let hop = |via: Option<&str>, dev: &str| Hop {
            via: via.map(Into::into),
            dev: dev.into(),
        };
        let json = r#"[
            {"dst":"default","gateway":"10.0.0.1","dev":"eth0","flags":["linkdown"]},
            {"dst":"default","gateway":"10.1.0.1","dev":"wlan0","flags":[]},
            {"dst":"default","flags":[],"nexthops":[
                {"gateway":"fe80::1","dev":"eth1","weight":1,"flags":[]},
                {"gateway":"fe80::2","dev":"eth1","weight":1,"flags":["dead"]}]},
            {"dst":"default","dev":"ppp0","scope":"link","flags":[]},
            {"type":"unreachable","dst":"default","dev":"lo","flags":[]}]"#;
        assert_eq!(
            parse_hops(json),
            [
                hop(Some("10.1.0.1"), "wlan0"),
                hop(Some("fe80::1"), "eth1"),
                hop(None, "ppp0")
            ]
        );
        assert!(parse_hops("").is_empty());
    }
}
