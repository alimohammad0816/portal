//! Split tunneling: chosen apps, domains, networks and countries go around
//! the tunnel (exclude mode) or are the only things that use it (include
//! mode). See `net` for the kernel side, `dnsproxy` for domains and `apps`
//! for per-app rules. Rule changes apply to the running connection; only
//! switching to or from include mode needs a reconnect, because OpenVPN
//! must start without installing its routes. `flows` deals with
//! connections that were already open when the rules changed.

pub mod apps;
pub mod dnsmsg;
pub mod dnsproxy;
pub mod flows;
pub mod geoip;
pub mod net;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use portal_core::names::TUNNEL_IFACE;
use portal_core::split::{DomainList, Rule};
use portal_core::{SplitMode, SplitSettings};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use self::dnsproxy::Proxy;

/// Facts about the running connection that split tunneling needs.
#[derive(Clone, Default)]
pub struct Link {
    pub server_ip: Option<String>,
    /// Called when the machine's routes change while split tunneling is
    /// on; answer with [`Split::network_changed`].
    pub on_routes: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct Split {
    /// Touch the kernel (root). Off in session/mock mode, where only the
    /// bookkeeping runs.
    system: bool,
    daemon_cgroup: Option<String>,
    mode: Option<SplitMode>,
    /// The DNS proxy, which the manager runs; split tunneling tells it
    /// which names to record.
    proxy: Option<Arc<Proxy>>,
    tracker: Option<apps::Tracker>,
    server_ip: Option<IpAddr>,
    /// What the physical network offers (exclude mode).
    direct: Option<net::Direct>,
    watcher: Option<JoinHandle<()>>,
    /// Rules in force, to tell what a change added or removed.
    nets: HashSet<String>,
    domains: Vec<Rule>,
    apps: Vec<String>,
    pending: Pending,
}

/// Changes since the last apply that open connections don't follow yet.
/// They keep working on their old side, so they're only closed on request.
#[derive(Debug, Default)]
struct Pending {
    /// Removed networks and the addresses of removed domains.
    targets: flows::Targets,
    /// Apps were added or removed.
    apps: bool,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.targets.is_empty() && !self.apps
    }
}

fn domain_rules(s: &SplitSettings) -> Vec<Rule> {
    rules(s)
        .into_iter()
        .filter(|r| matches!(r, Rule::Domain(_) | Rule::Subdomains(_)))
        .collect()
}

fn nets_of<'a>(items: impl IntoIterator<Item = &'a String>) -> Vec<flows::Net> {
    items
        .into_iter()
        .filter_map(|n| flows::Net::parse(n))
        .collect()
}

fn rules(s: &SplitSettings) -> Vec<Rule> {
    s.hosts.iter().filter_map(|h| Rule::parse(h).ok()).collect()
}

/// Static set contents: listed networks plus country ranges.
fn static_sets(s: &SplitSettings, countries: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let listed = rules(s)
        .iter()
        .filter_map(Rule::nft_element)
        .collect::<Vec<_>>();
    for e in listed.into_iter().chain(countries.iter().cloned()) {
        if e.contains(':') {
            v6.push(e)
        } else {
            v4.push(e)
        }
    }
    (v4, v6)
}

impl Split {
    pub fn new(system: bool, daemon_cgroup: Option<String>) -> Self {
        Split {
            system,
            daemon_cgroup,
            mode: None,
            proxy: None,
            tracker: None,
            server_ip: None,
            direct: None,
            watcher: None,
            nets: HashSet::new(),
            domains: Vec::new(),
            apps: Vec::new(),
            pending: Pending::default(),
        }
    }

    /// Open connections still follow rules that have since changed.
    ///
    /// Never the case on macOS: a connection's packets follow the routes as
    /// they are now, so one that changed sides is reset right away. Nor on
    /// Windows, where the firewall stops it.
    pub fn pending(&self) -> bool {
        cfg!(target_os = "linux") && self.mode.is_some() && !self.pending.is_empty()
    }

    pub fn mode(&self) -> Option<SplitMode> {
        self.mode
    }

    pub fn apps_moved(&self) -> usize {
        self.tracker.as_ref().map_or(0, apps::Tracker::count)
    }

    fn tracker(&mut self) -> Result<&mut apps::Tracker> {
        if self.tracker.is_none() {
            self.tracker = Some(apps::Tracker::new()?);
        }
        Ok(self.tracker.as_mut().expect("just set"))
    }

    /// Set everything up for a fresh connection. Domain rules need the DNS
    /// proxy.
    pub fn start(
        &mut self,
        s: &SplitSettings,
        countries: &[String],
        link: &Link,
        proxy: Option<Arc<Proxy>>,
    ) -> Result<()> {
        self.stop();
        if !s.enabled {
            return Ok(());
        }
        let mode = s.mode;
        let (v4, v6) = static_sets(s, countries);
        let server_ip: Option<IpAddr> = link.server_ip.as_deref().and_then(|ip| ip.parse().ok());
        if self.system {
            self.tracker()?;
            // In include mode only the split names' lookups are ours.
            let capture_dns = match proxy.as_ref().map(|p| p.addr) {
                Some(SocketAddr::V4(a)) if mode == SplitMode::Exclude => Some(a),
                _ => None,
            };
            let spec = net::Spec {
                mode,
                iface: TUNNEL_IFACE.into(),
                daemon_cgroup: self.daemon_cgroup.clone(),
                capture_dns,
                static_v4: v4.clone(),
                static_v6: v6.clone(),
                server: server_ip,
            };
            let direct = match net::start(&spec) {
                Ok(d) => d,
                Err(e) => {
                    // `stop` only cleans up once a mode is set.
                    self.mode = Some(mode);
                    self.stop();
                    return Err(e);
                }
            };
            if mode == SplitMode::Exclude {
                self.direct = Some(direct);
                self.watcher = link.on_routes.clone().map(|f| net::watch(move || f()));
            }
            match proxy {
                Some(p) => {
                    p.update(|c| {
                        c.mode = Some(mode);
                        c.direct_v6 = direct.v6;
                    });
                    p.set_domains(DomainList::new(&rules(s)));
                    self.proxy = Some(p);
                }
                None => warn!("split DNS isn't available, domain rules won't apply"),
            }
            self.tracker()?.set_apps(&s.apps);
        }
        self.mode = Some(mode);
        self.server_ip = server_ip;
        self.nets = v4.iter().chain(&v6).cloned().collect();
        self.domains = domain_rules(s);
        self.apps = s.apps.iter().map(|a| a.path.clone()).collect();
        self.pending = Pending::default();
        if self.system {
            // Connections that were open before split tunneling started.
            let targets = flows::Targets {
                ips: self.seed_looked_up(&self.domains.clone()),
                nets: nets_of(&self.nets),
            };
            self.close_broken(&targets);
            if !self.domains.is_empty() {
                flows::flush_dns_cache();
            }
        }
        info!(
            "split tunneling on ({mode:?}): {} apps, {} hosts, {} country networks",
            s.apps.len(),
            s.hosts.len(),
            countries.len()
        );
        Ok(())
    }

    /// Apply changed rules to the running connection (same mode).
    pub fn update(&mut self, s: &SplitSettings, countries: &[String]) -> Result<()> {
        if self.mode.is_none() {
            return Ok(());
        }
        if self.system {
            let (v4, v6) = static_sets(s, countries);
            net::set_static(&v4, &v6)?;
            let nets: HashSet<String> = v4.into_iter().chain(v6).collect();
            let added_nets = nets_of(nets.difference(&self.nets));
            self.pending
                .targets
                .nets
                .extend(nets_of(self.nets.difference(&nets)));
            self.nets = nets;

            let domains = domain_rules(s);
            let added: Vec<Rule> = domains
                .iter()
                .filter(|d| !self.domains.contains(d))
                .cloned()
                .collect();
            let removed = self.domains.iter().any(|d| !domains.contains(d));
            self.domains = domains;
            if let Some(p) = &self.proxy {
                let gone = p.set_domains(DomainList::new(&rules(s)));
                if !gone.is_empty() {
                    info!(
                        "split: dropping {} address(es) of removed domains",
                        gone.len()
                    );
                    net::forget_dynamic(&gone);
                    self.pending.targets.ips.extend(gone);
                }
            }

            // Connections to what was just added break if left alone (see
            // `flows`), so they're closed now.
            let targets = flows::Targets {
                ips: self.seed_looked_up(&added),
                nets: added_nets,
            };
            self.close_broken(&targets);
            if let Some(p) = &self.proxy
                && !added.is_empty()
            {
                p.prepare(&DomainList::new(&added));
            }
            if !added.is_empty() || removed {
                flows::flush_dns_cache();
            }

            let apps: Vec<String> = s.apps.iter().map(|a| a.path.clone()).collect();
            if apps != self.apps {
                self.pending.apps = true;
                self.apps = apps;
            }
            self.tracker()?.set_apps(&s.apps);
            if cfg!(windows) {
                self.close_removed();
            }
        }
        Ok(())
    }

    /// Routes changed (another Wi-Fi, a cable, a router restart, IPv6
    /// coming or going): keep split traffic on the physical network.
    pub fn network_changed(&mut self) {
        let Some(before) = self.direct else { return };
        let now = match net::sync_direct(TUNNEL_IFACE, self.server_ip) {
            Ok(d) => d,
            Err(e) => {
                warn!("split routes: {e:#}");
                return;
            }
        };
        if now == before {
            return;
        }
        info!("split: the physical network changed: {now:?}");
        if now.v6 != before.v6 {
            if let Err(e) = net::set_direct_v6(now.v6) {
                warn!("split IPv6 rules: {e:#}");
                return;
            }
            if let Some(p) = &self.proxy {
                p.update(|c| c.direct_v6 = now.v6);
            }
        }
        self.direct = Some(now);
    }

    /// Look the split domains up again (their resolvers are known now, or
    /// have changed).
    pub fn prepare_domains(&self) {
        if let Some(p) = &self.proxy
            && !self.domains.is_empty()
        {
            p.prepare(&DomainList::new(&self.domains));
        }
    }

    /// Split the addresses apps already looked up for `domains` (they keep
    /// using them without asking again), and return everything split for
    /// those domains.
    fn seed_looked_up(&self, domains: &[Rule]) -> HashSet<IpAddr> {
        let Some(p) = &self.proxy else {
            return HashSet::new();
        };
        if domains.is_empty() {
            return HashSet::new();
        }
        let list = DomainList::new(domains);
        let entries = p.seed(&list);
        if !entries.is_empty() {
            info!(
                "split: {} address(es) apps already looked up",
                entries.len()
            );
            if let Err(e) = net::add_dynamic(&entries) {
                warn!("adding looked-up split addresses: {e:#}");
            }
        }
        p.learned_for(&list).into_iter().collect()
    }

    fn tunnel_addrs() -> HashSet<IpAddr> {
        net::iface_addrs(TUNNEL_IFACE).unwrap_or_default()
    }

    /// Close connections to `targets` that the change moved to the other
    /// side: in exclude mode those that went through the tunnel (they use
    /// its address), in include mode those that didn't.
    fn close_broken(&self, targets: &flows::Targets) {
        if targets.is_empty() {
            return;
        }
        let tunnel = Self::tunnel_addrs();
        let exclude = self.mode == Some(SplitMode::Exclude);
        self.close(|s| {
            let sel = flows::Selection {
                targets,
                apps: None,
                daemon_cgroup: self.daemon_cgroup.as_deref(),
                server_ip: self.server_ip,
            };
            flows::select(s, &sel)
                .into_iter()
                .filter(|x| tunnel.contains(&x.local.0) == exclude)
                .collect()
        });
    }

    /// Close connections to what's no longer listed, which the firewall
    /// stops on the side they're on.
    fn close_removed(&mut self) {
        let targets = std::mem::take(&mut self.pending).targets;
        if targets.is_empty() {
            return;
        }
        let tunnel = Self::tunnel_addrs();
        let exclude = self.mode == Some(SplitMode::Exclude);
        self.close(|s| {
            let sel = flows::Selection {
                targets: &targets,
                apps: None,
                daemon_cgroup: None,
                server_ip: self.server_ip,
            };
            flows::select(s, &sel)
                .into_iter()
                .filter(|x| tunnel.contains(&x.local.0) != exclude)
                .collect()
        });
    }

    fn close(&self, pick: impl FnOnce(&[flows::Sock]) -> Vec<flows::Sock>) -> usize {
        let socks = match flows::established() {
            Ok(s) => s,
            Err(e) => {
                warn!("listing connections: {e:#}");
                return 0;
            }
        };
        let victims = pick(&socks);
        if victims.is_empty() {
            return 0;
        }
        match flows::kill(&victims) {
            Ok(()) => {
                info!(
                    "split: closed {} connection(s) to apply rules",
                    victims.len()
                );
                victims.len()
            }
            Err(e) => {
                warn!("closing connections: {e:#}");
                0
            }
        }
    }

    /// Make open connections follow the current rules: close those still on
    /// the side an earlier rule set chose. Apps reconnect right away.
    pub fn apply_now(&mut self) -> Result<usize> {
        anyhow::ensure!(self.mode.is_some(), "Split tunneling is off.");
        if !self.system {
            self.pending = Pending::default();
            return Ok(0);
        }
        let domains = self.domains.clone();
        let current = flows::Targets {
            ips: self.seed_looked_up(&domains),
            nets: nets_of(&self.nets),
        };
        let tunnel = Self::tunnel_addrs();
        let exclude = self.mode == Some(SplitMode::Exclude);
        let owned = flows::cgroup_socket_inodes(Path::new(apps::CGROUP_ROOT), apps::CGROUP);
        let pending = std::mem::take(&mut self.pending);
        let n = self.close(|socks| {
            let base = |targets, apps| flows::Selection {
                targets,
                apps,
                daemon_cgroup: self.daemon_cgroup.as_deref(),
                server_ip: self.server_ip,
            };
            let mut out =
                flows::select(socks, &base(&pending.targets, Some((apps::CGROUP, &owned))));
            out.extend(
                flows::select(socks, &base(&current, None))
                    .into_iter()
                    .filter(|x| tunnel.contains(&x.local.0) == exclude),
            );
            out.sort_by_key(|s| s.inode);
            out.dedup_by_key(|s| s.inode);
            out
        });
        flows::flush_dns_cache();
        Ok(n)
    }

    /// Turn split tunneling off on a running connection. Connections that
    /// went around the tunnel can't move into it, so they're closed.
    pub fn turn_off(&mut self) {
        let targets = flows::Targets {
            ips: self
                .proxy
                .as_ref()
                .map(|p| p.learned_for(&DomainList::new(&self.domains)))
                .unwrap_or_default()
                .into_iter()
                .chain(self.pending.targets.ips.iter().copied())
                .collect(),
            nets: nets_of(&self.nets)
                .into_iter()
                .chain(self.pending.targets.nets.iter().copied())
                .collect(),
        };
        let was = self.mode;
        self.stop();
        if !self.system || was.is_none() {
            return;
        }
        let none = HashSet::new();
        self.close(|socks| {
            flows::select(
                socks,
                &flows::Selection {
                    targets: &targets,
                    apps: Some((apps::CGROUP, &none)),
                    daemon_cgroup: self.daemon_cgroup.as_deref(),
                    server_ip: self.server_ip,
                },
            )
        });
    }

    /// Move a process (and its future children) into the split cgroup.
    pub fn bypass(&mut self, pid: u32) -> Result<()> {
        anyhow::ensure!(
            self.system,
            "per-app split tunneling needs the system service"
        );
        self.tracker()?.add(pid, true)
    }

    pub fn stop(&mut self) {
        if let Some(w) = self.watcher.take() {
            w.abort();
        }
        self.direct = None;
        if let Some(p) = self.proxy.take() {
            // The proxy may keep running for blocking.
            p.set_domains(DomainList::default());
            p.update(|c| c.mode = None);
        }
        if let Some(t) = self.tracker.as_mut() {
            t.stop();
        }
        if self.mode.take().is_some() && self.system {
            if let Err(e) = net::stop() {
                warn!("removing split rules: {e:#}");
            }
            info!("split tunneling off");
        }
        self.pending = Pending::default();
        self.nets.clear();
        self.domains.clear();
        self.apps.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_static_sets() {
        let s = SplitSettings {
            enabled: true,
            hosts: vec!["*.ir".into(), "10.1.0.0/16".into(), "2001:db8::/32".into()],
            ..SplitSettings::default()
        };
        let (v4, v6) = static_sets(&s, &["5.0.0.0/8".into(), "2a01::/16".into()]);
        assert_eq!(v4, vec!["10.1.0.0/16", "5.0.0.0/8"]);
        assert_eq!(v6, vec!["2001:db8::/32", "2a01::/16"]);
    }

    #[test]
    fn session_mode_only_tracks_state() {
        let mut sp = Split::new(false, None);
        let s = SplitSettings {
            enabled: true,
            ..SplitSettings::default()
        };
        sp.start(&s, &[], &Link::default(), None).unwrap();
        assert_eq!(sp.mode(), Some(SplitMode::Exclude));
        sp.stop();
        assert_eq!(sp.mode(), None);
    }

    /// The whole thing against the real kernel: an app that asks a public
    /// DNS server directly, a network that goes away and comes back, and a
    /// change of location while the app keeps using a cached address.
    /// Needs to create a cgroup on top of what the `net` tests need.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore]
    async fn netns_excluded_domain_stays_outside() {
        use super::dnsmsg::tests::{answer, query};
        use super::dnsproxy::{ProxyConfig, SharedLearned, Sink};
        use super::net::linux::tests::{fake_network, leaves_via, sh};
        use std::time::Duration;
        use tokio::net::UdpSocket;

        fake_network(true);
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            loop {
                let (n, from) = up.recv_from(&mut buf).await.unwrap();
                let r = answer(&buf[..n], &[[2, 144, 1, 1]], 60);
                up.send_to(&r, from).await.unwrap();
            }
        });
        let learned = SharedLearned::default();
        let proxy = || {
            let cfg = ProxyConfig {
                mode: None,
                filter: Arc::default(),
                domains: DomainList::default(),
                vpn: vec!["127.0.0.1".parse().unwrap()],
                direct: vec![],
                direct_v6: false,
                upstream_port: port,
            };
            Arc::new(
                Proxy::start(
                    "127.0.0.153:0".parse().unwrap(),
                    cfg,
                    Sink::System,
                    learned.clone(),
                )
                .unwrap(),
            )
        };
        let settings = SplitSettings {
            enabled: true,
            hosts: vec!["*.snapp.ir".into()],
            ..SplitSettings::default()
        };
        let (tx, mut routes) = tokio::sync::mpsc::unbounded_channel();
        let link = Link {
            server_ip: Some("203.0.113.1".into()),
            on_routes: Some(Arc::new(move || {
                let _ = tx.send(());
            })),
        };
        let mut sp = Split::new(true, None);
        let first = proxy();
        sp.start(&settings, &[], &link, Some(first.clone()))
            .unwrap();
        assert_eq!(leaves_via("2.144.1.1"), "portal0", "nobody asked yet");

        let app = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        app.connect("8.8.8.8:53").await.unwrap();
        app.send(&query(1, "api.snapp.ir")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), app.recv(&mut [0; 512]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(leaves_via("2.144.1.1"), "eth0");

        // The watcher's first report, then the network goes and returns.
        routes.recv().await.unwrap();
        sp.network_changed();
        sh("ip link set eth0 down; ip link set eth0 up
            ip route add default via 192.168.1.1 dev eth0
            ip neigh replace 192.168.1.1 lladdr 02:00:00:00:00:01 dev eth0");
        tokio::time::timeout(Duration::from_secs(3), routes.recv())
            .await
            .unwrap();
        sp.network_changed();
        assert_eq!(leaves_via("2.144.1.1"), "eth0", "after the link came back");

        // Another location: everything is torn down and set up again, and
        // the app doesn't look the name up a second time.
        sp.stop();
        first.stop();
        assert_eq!(leaves_via("2.144.1.1"), "portal0", "split is off");
        sp.start(&settings, &[], &link, Some(proxy())).unwrap();
        assert_eq!(leaves_via("2.144.1.1"), "eth0", "after switching location");
        sp.stop();
    }
}
