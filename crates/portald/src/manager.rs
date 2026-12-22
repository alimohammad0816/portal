//! Connection state machine. Owns the profile store, the settings and the
//! current session; turns backend events into a [`Status`]; keeps the
//! firewall, DNS and split tunneling in line with the connection;
//! publishes changes.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use portal_core::blocking::BLOCKLISTS;
use portal_core::names::TUNNEL_IFACE;
use portal_core::split::{DomainList, Rule};
use portal_core::{
    BlocklistStatus, ConnState, DnsMode, FirewallMode, InputKind, Profile, ProfileEdit, Settings,
    SplitMode, Status,
};
use tokio::sync::{Mutex, mpsc};
use tracing::{info, warn};

use crate::backend::{Backend, Credentials, Event, EventTx, Launch, SessionHandle};
use crate::blocking::Filter;
use crate::dns::LinkDns;
use crate::firewall::{self, Firewall, Plan};
use crate::gateway::Gateway;
use crate::profiles::{ProfileStore, write_private};
use crate::split::dnsproxy::{self, Proxy, ProxyConfig, SharedLearned, Sink};
use crate::split::net::Side;
use crate::split::{Link, Split, geoip};

const LOG_LINES: usize = 500;
/// How often to look for blocklists that are due for a download.
const BLOCKLIST_CHECK: std::time::Duration = std::time::Duration::from_secs(3600);

/// Something clients should hear about.
#[derive(Debug, Clone)]
pub enum Notice {
    Status(Status),
    Log(String),
    Settings(Settings),
}

/// How the manager touches the system.
pub struct Platform {
    /// Load firewall rules, configure DNS and routing. Off in session
    /// (development) mode, where we aren't root.
    pub system: bool,
    pub settings_path: PathBuf,
    /// Where country IP lists are cached.
    pub geoip_dir: PathBuf,
    /// Where blocklists are cached.
    pub blocklist_dir: PathBuf,
}

/// A blocklist in memory.
struct List {
    hashes: Arc<Vec<u64>>,
    status: BlocklistStatus,
}

pub struct Manager {
    store: ProfileStore,
    backend: Arc<dyn Backend>,
    status: Status,
    session: Option<SessionHandle>,
    seq: u64,
    user_stopped: bool,
    last_bytes: Option<(Instant, u64, u64)>,
    log: VecDeque<String>,
    events: EventTx,
    notices: mpsc::UnboundedSender<Notice>,

    settings: Settings,
    platform: Platform,
    firewall: Firewall,
    /// Addresses OpenVPN may be trying.
    remotes: Vec<IpAddr>,
    daemon_cgroup: Option<String>,
    resolver_cgroup: Option<String>,
    /// The tunnel dropped without the user asking; with the firewall on
    /// `Auto`, traffic stays blocked until they reconnect or disconnect.
    blocked_after_drop: bool,
    /// DNS servers and search domains the server pushed this session.
    pushed: (Vec<IpAddr>, Vec<String>),
    /// resolved now sends lookups through the tunnel.
    dns_ready: bool,

    split: Split,
    /// Whether this session's OpenVPN runs without its own routes (include
    /// mode). Fixed for the session.
    session_include: bool,
    /// Country ranges currently loaded, and for which countries.
    geo: (Vec<String>, Vec<String>),
    /// The physical network's resolvers, learned when DNS was applied.
    direct_dns: Vec<IpAddr>,
    gateway: Option<Gateway>,
    /// Local DNS forwarder for split domains and blocking, while
    /// connected and either needs it.
    dns_proxy: Option<Arc<Proxy>>,
    /// Addresses apps looked up, kept across connections.
    learned: SharedLearned,
    /// Blocklists that are on, by id.
    lists: HashMap<String, List>,
    filter: Arc<Filter>,

    pending: Option<Pending>,
    /// What this session was started with, kept only while it runs or
    /// waits for the user, to answer a dynamic challenge.
    session_secrets: Option<Credentials>,
}

/// The connection is waiting for the user.
#[derive(Debug, Clone)]
enum Pending {
    /// The session is still running and takes the answer directly.
    Live,
    /// The session ended; connect again with what the user gives us. A
    /// dynamic challenge carries its state id and username.
    Restart { crv1: Option<(String, String)> },
}

pub type Shared = Arc<Mutex<Manager>>;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_settings(path: &PathBuf) -> Settings {
    let mut s = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            warn!("ignoring unreadable {}: {e}", path.display());
            Settings::default()
        }),
        Err(_) => Settings::default(),
    };
    s.split.migrate();
    s
}

fn wants_include(s: &Settings) -> bool {
    s.split.enabled && s.split.mode == SplitMode::Include
}

impl Manager {
    /// Build the manager, apply the firewall for the saved settings, and
    /// start the task that feeds it backend events.
    pub fn spawn(
        store: ProfileStore,
        backend: Arc<dyn Backend>,
        notices: mpsc::UnboundedSender<Notice>,
        platform: Platform,
    ) -> Shared {
        let (events, mut rx) = mpsc::unbounded_channel();
        let settings = load_settings(&platform.settings_path);
        let (daemon_cgroup, resolver_cgroup) = if platform.system {
            (firewall::own_cgroup(), firewall::resolver_cgroup())
        } else {
            (None, None)
        };
        let mut mgr = Manager {
            store,
            backend,
            status: Status::default(),
            session: None,
            seq: 0,
            user_stopped: false,
            last_bytes: None,
            log: VecDeque::with_capacity(LOG_LINES),
            events,
            notices,
            settings,
            firewall: Firewall::new(platform.system),
            split: Split::new(platform.system, daemon_cgroup.clone()),
            platform,
            remotes: Vec::new(),
            daemon_cgroup,
            resolver_cgroup,
            blocked_after_drop: false,
            pushed: (Vec::new(), Vec::new()),
            dns_ready: false,
            session_include: false,
            geo: (Vec::new(), Vec::new()),
            direct_dns: Vec::new(),
            gateway: None,
            dns_proxy: None,
            learned: SharedLearned::default(),
            lists: HashMap::new(),
            filter: Arc::default(),
            pending: None,
            session_secrets: None,
        };
        mgr.sync_firewall();
        mgr.load_geo();
        mgr.load_blocklists();
        let mgr = Arc::new(Mutex::new(mgr));
        let weak = Arc::downgrade(&mgr);
        tokio::spawn(async move {
            while let Some((seq, event)) = rx.recv().await {
                let Some(mgr) = weak.upgrade() else { break };
                mgr.lock().await.on_event(seq, event);
            }
        });
        // Split addresses expire; apps may use them for longer.
        let weak = Arc::downgrade(&mgr);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(dnsproxy::REFRESH);
            loop {
                tick.tick().await;
                let Some(mgr) = weak.upgrade() else { break };
                mgr.lock().await.split.prepare_domains();
            }
        });
        // Lists age while the service runs, connected or not.
        let weak = Arc::downgrade(&mgr);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(BLOCKLIST_CHECK);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(mgr) = weak.upgrade() else { break };
                let mut m = mgr.lock().await;
                if m.load_lists(false) > 0 {
                    m.publish();
                }
            }
        });
        mgr
    }

    pub fn profiles(&self) -> &[Profile] {
        self.store.list()
    }

    /// The status as clients see it.
    pub fn status(&self) -> Status {
        let mut s = self.status.clone();
        s.blocklists = BLOCKLISTS
            .iter()
            .filter_map(|b| self.lists.get(b.id))
            .map(|l| l.status.clone())
            .collect();
        s.blocked_queries = self.dns_proxy.as_ref().map_or(0, |p| p.blocked());
        s
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn log(&self) -> Vec<String> {
        self.log.iter().cloned().collect()
    }

    pub fn import(&mut self, file_name: &str, content: &str) -> Result<Profile> {
        let p = self.store.import(file_name, content)?;
        info!("imported profile {} ({})", p.name, p.id);
        Ok(p)
    }

    pub fn update(&mut self, id: &str, edit: &ProfileEdit) -> Result<Profile> {
        self.store.update(id, edit)
    }

    pub fn reorder(&mut self, ids: &[String]) -> Result<()> {
        self.store.reorder(ids)
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        if self.status.profile_id.as_deref() == Some(id) && self.session.is_some() {
            bail!("Disconnect before removing the profile in use.");
        }
        self.store.remove(id)
    }

    pub fn set_settings(&mut self, mut new: Settings) -> Result<Settings> {
        // An older client still means "domain plus subdomains".
        new.split.migrate();
        new.validate().map_err(|e| anyhow!(e))?;
        let old = std::mem::replace(&mut self.settings, new.clone());
        if let Err(e) = write_private(
            &self.platform.settings_path,
            &serde_json::to_vec_pretty(&new)?,
        )
        .context("saving settings")
        {
            self.settings = old;
            return Err(e);
        }
        info!("settings changed: {new:?}");
        if self.settings.firewall != FirewallMode::Auto {
            self.blocked_after_drop = false;
        }
        if old.split.countries != new.split.countries {
            self.load_geo();
        }
        if old.blocking != new.blocking {
            self.load_blocklists();
        }
        if self.status.state == ConnState::Connected {
            // Before split tunneling, which needs the proxy to start.
            let proxy_changed = self.sync_proxy();
            self.apply_split_change(&old);
            if proxy_changed
                || new.dns != old.dns
                || new.split.enabled != old.split.enabled
                || new.blocking.active() != old.blocking.active()
            {
                self.apply_dns();
            }
        }
        self.sync_firewall();
        self.publish();
        let _ = self.notices.send(Notice::Settings(self.settings.clone()));
        Ok(self.settings.clone())
    }

    /// Bring split tunneling on the running connection in line with the
    /// settings, as far as possible without reconnecting.
    fn apply_split_change(&mut self, old: &Settings) {
        let s = self.settings.split.clone();
        if wants_include(&self.settings) != self.session_include {
            // OpenVPN's routes were set up for the other mode.
            self.status.split_needs_reconnect = true;
            return;
        }
        self.status.split_needs_reconnect = false;
        let result = match (old.split.enabled, s.enabled, self.split.mode()) {
            (_, false, Some(_)) => {
                self.split.turn_off();
                Ok(())
            }
            (_, true, Some(mode)) if mode == s.mode => self.split.update(&s, &self.geo.1),
            (_, true, _) => self.start_split(),
            _ => Ok(()),
        };
        if let Err(e) = result {
            self.split_failed(e);
        }
        self.refresh_split_status();
    }

    fn start_split(&mut self) -> Result<()> {
        let (events, seq) = (self.events.clone(), self.seq);
        let link = Link {
            server_ip: self.status.server_ip.clone(),
            on_routes: Some(Arc::new(move || {
                let _ = events.send((seq, Event::RoutesChanged));
            })),
        };
        self.split.start(
            &self.settings.split,
            &self.geo.1,
            &link,
            self.dns_proxy.clone(),
        )
    }

    /// Run the DNS proxy while connected, if split tunneling or blocking
    /// needs it. Returns whether it started or stopped.
    fn sync_proxy(&mut self) -> bool {
        let want = self.platform.system
            && self.status.state == ConnState::Connected
            && (self.settings.split.enabled || self.settings.blocking.active());
        match (self.dns_proxy.is_some(), want) {
            (false, true) => {
                let config = ProxyConfig {
                    mode: None,
                    domains: DomainList::default(),
                    vpn: self.vpn_dns(),
                    direct: self.direct_dns.clone(),
                    direct_v6: false,
                    upstream_port: 53,
                    filter: self.filter.clone(),
                };
                let started =
                    crate::split::net::claim_loopback(dnsproxy::LISTEN.ip().to_owned().into())
                        .and_then(|()| {
                            let listen = SocketAddr::V4(dnsproxy::LISTEN);
                            Proxy::start(listen, config, Sink::System, self.learned.clone())
                        });
                match started {
                    Ok(p) => {
                        self.dns_proxy = Some(Arc::new(p));
                        true
                    }
                    Err(e) => {
                        warn!("DNS proxy: {e:#}");
                        self.push_log(format!(
                            "Split domains and blocking aren't available: {e:#}"
                        ));
                        false
                    }
                }
            }
            (true, false) => {
                self.stop_proxy();
                true
            }
            _ => false,
        }
    }

    fn stop_proxy(&mut self) {
        if let Some(p) = self.dns_proxy.take() {
            p.stop();
        }
    }

    /// Tell the proxy which resolvers to ask.
    fn proxy_dns(&self) {
        if let Some(p) = &self.dns_proxy {
            let (vpn, direct) = (self.vpn_dns(), self.direct_dns.clone());
            p.update(|c| {
                c.vpn = vpn;
                c.direct = direct;
            });
        }
    }

    /// Load the blocklists that are on, in the background: from the cache,
    /// or downloaded when it's missing or a day old. Lists turned off are
    /// dropped from memory.
    fn load_blocklists(&mut self) {
        self.load_lists(false);
    }

    /// Download every list that's on now, even if it's fresh.
    pub fn update_blocklists(&mut self) -> Result<()> {
        if self.settings.blocking.lists.is_empty() {
            bail!("No blocklists are on.");
        }
        self.load_lists(true);
        self.publish();
        Ok(())
    }

    /// Start loading the lists that need it (all of them with `force`);
    /// returns how many started.
    fn load_lists(&mut self, force: bool) -> usize {
        let mut started = 0;
        let on = self.settings.blocking.lists.clone();
        self.lists.retain(|id, _| on.contains(id));
        let stale = |l: &List| {
            l.status
                .updated_at
                .is_some_and(|t| now().saturating_sub(t) > crate::blocking::MAX_AGE.as_secs())
        };
        for id in on {
            let Some(list) = portal_core::blocking::blocklist(&id) else {
                continue;
            };
            let entry = self.lists.entry(id.clone()).or_insert_with(|| List {
                hashes: Arc::default(),
                status: BlocklistStatus {
                    id: id.clone(),
                    ..BlocklistStatus::default()
                },
            });
            let need = force || entry.status.updated_at.is_none() || stale(entry);
            if entry.status.loading || !need {
                continue;
            }
            entry.status.loading = true;
            started += 1;
            let (dir, events, seq) = (
                self.platform.blocklist_dir.clone(),
                self.events.clone(),
                self.seq,
            );
            tokio::spawn(async move {
                let result = crate::blocking::load(&dir, list, force)
                    .await
                    .map_err(|e| format!("{e:#}"));
                let _ = events.send((seq, Event::BlocklistLoaded { id, result }));
            });
        }
        self.rebuild_filter();
        started
    }

    /// Put the loaded lists and the user's rules together for the proxy.
    fn rebuild_filter(&mut self) {
        let b = &self.settings.blocking;
        let lists = b
            .lists
            .iter()
            .filter_map(|id| self.lists.get(id))
            .map(|l| l.hashes.as_slice());
        let filter = Arc::new(Filter::new(lists, b, self.server_names()));
        self.filter = filter.clone();
        if let Some(p) = &self.dns_proxy {
            p.update(|c| c.filter = filter);
        }
    }

    /// Names of the current profile's servers, which are never blocked.
    fn server_names(&self) -> Vec<String> {
        let Some(id) = self.status.profile_id.as_deref() else {
            return Vec::new();
        };
        let config = self.store.config_text(id).unwrap_or_default();
        let mut names: Vec<String> = config
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                (w.next()?.trim_start_matches("--") == "remote")
                    .then(|| w.next().map(str::to_string))
                    .flatten()
            })
            .collect();
        if let Some(p) = self.store.get(id) {
            names.push(p.remote_host.clone());
        }
        names.sort();
        names.dedup();
        names
    }

    /// Run the proxy gateway while connected, if it's on.
    fn sync_gateway(&mut self) {
        let want = self.settings.proxy_gateway.enabled && self.status.state == ConnState::Connected;
        let port = self.settings.proxy_gateway.port;
        let running_port = self.gateway.as_ref().map(|g| g.addr.port());
        if want && running_port == Some(port) {
            return;
        }
        if let Some(g) = self.gateway.take() {
            g.stop();
        }
        self.status.proxy_address = None;
        if !want {
            return;
        }
        let Some(ip) = crate::gateway::lan_address(TUNNEL_IFACE) else {
            self.push_log("Proxy gateway: no LAN address to listen on.".into());
            return;
        };
        let side = if self.split.mode() == Some(SplitMode::Include) {
            Side::Tunnel
        } else {
            Side::Default
        };
        match Gateway::start(ip, port, side) {
            Ok(g) => {
                self.status.proxy_address = Some(g.addr.to_string());
                self.gateway = Some(g);
            }
            Err(e) => {
                warn!("proxy gateway: {e:#}");
                self.push_log(format!("Proxy gateway couldn't start: {e:#}"));
            }
        }
    }

    fn split_failed(&mut self, e: anyhow::Error) {
        warn!("split tunneling: {e:#}");
        self.push_log(format!("Split tunneling couldn't start: {e:#}"));
        self.status.error = Some(format!("Split tunneling: {e:#}"));
    }

    fn refresh_split_status(&mut self) {
        self.status.split_active = self.split.mode().is_some();
        self.status.split_pending = self.split.pending();
        self.status.split_processes = self.split.apps_moved();
    }

    /// Load country lists in the background.
    fn load_geo(&mut self) {
        let countries = self.settings.split.countries.clone();
        if countries == self.geo.0 {
            return;
        }
        if countries.is_empty() {
            self.geo = (Vec::new(), Vec::new());
            return;
        }
        let (dir, events, seq) = (
            self.platform.geoip_dir.clone(),
            self.events.clone(),
            self.seq,
        );
        tokio::spawn(async move {
            let mut networks = Vec::new();
            for c in &countries {
                match geoip::networks(&dir, c).await {
                    Ok(n) => networks.extend(n),
                    Err(e) => warn!("country list {c}: {e:#}"),
                }
            }
            let _ = events.send((
                seq,
                Event::GeoLoaded {
                    countries,
                    networks,
                },
            ));
        });
    }

    /// Move the calling process into the split cgroup (`portal bypass`).
    /// Close open connections that still follow older split rules.
    /// Returns how many were closed.
    pub fn apply_split(&mut self) -> Result<usize> {
        let n = self.split.apply_now()?;
        self.refresh_split_status();
        self.publish();
        Ok(n)
    }

    pub fn bypass(&mut self, pid: u32) -> Result<()> {
        self.split.bypass(pid)?;
        self.refresh_split_status();
        self.publish();
        Ok(())
    }

    /// First half of connecting: validate, take the old session out so the
    /// caller can stop it without holding the lock, and show "connecting".
    /// The firewall keeps blocking across a location switch.
    pub fn begin_connect(
        &mut self,
        id: &str,
        creds: &Credentials,
    ) -> Result<Option<SessionHandle>> {
        if self.store.get(id).is_none() {
            bail!("No profile with id {id}.");
        }
        if self.store.needs_credentials(id) && creds.username.is_empty() {
            bail!("This profile needs a username and password.");
        }
        let old = self.session.take();
        self.split.stop();
        self.stop_proxy();
        self.pending = None;
        self.session_secrets = Some(creds.clone());
        self.seq += 1;
        self.user_stopped = false;
        self.last_bytes = None;
        self.blocked_after_drop = false;
        self.pushed = (Vec::new(), Vec::new());
        self.drop_dns();
        self.session_include = wants_include(&self.settings);
        self.status = Status {
            state: ConnState::Connecting,
            profile_id: Some(id.to_string()),
            ..Status::default()
        };
        self.sync_firewall();
        self.publish();
        Ok(old)
    }

    /// Second half: start the new session (unless another connect or a
    /// disconnect happened while the old one was stopping).
    pub fn finish_connect(&mut self, id: &str, creds: Credentials) -> Result<()> {
        if self.status.profile_id.as_deref() != Some(id)
            || self.status.state != ConnState::Connecting
        {
            return Ok(());
        }
        let launch = match self.launch(id) {
            Ok(l) => l,
            Err(e) => {
                self.status.state = ConnState::Disconnected;
                self.status.error = Some(format!("{e:#}"));
                self.sync_firewall();
                self.publish();
                return Err(e);
            }
        };
        match self
            .backend
            .start(self.seq, launch, creds, self.events.clone())
        {
            Ok(handle) => {
                self.session = Some(handle);
                Ok(())
            }
            Err(e) => {
                self.status.state = ConnState::Disconnected;
                self.status.error = Some(format!("{e:#}"));
                self.sync_firewall();
                self.publish();
                Err(e)
            }
        }
    }

    /// The config OpenVPN runs: the profile, its extra options, and the
    /// app's proxy.
    fn launch(&self, id: &str) -> Result<Launch> {
        let profile = self
            .store
            .get(id)
            .ok_or_else(|| anyhow!("profile disappeared"))?;
        let mut config = self.store.config_text(id)?;
        let proxy = &self.settings.connection_proxy;
        if let Some(lines) = proxy.directives() {
            config = portal_core::ovpn::strip_proxies(&config);
            config.push_str("\n# Portal: connection proxy\n");
            config.push_str(&lines);
        }
        if !profile.extra_directives.is_empty() {
            config.push_str("\n# Portal: extra options\n");
            config.push_str(&profile.extra_directives);
        }
        // Include mode: OpenVPN must not route anything itself; split rules
        // decide what enters the tunnel.
        let args = if self.session_include {
            vec!["--route-noexec".to_string()]
        } else {
            Vec::new()
        };
        Ok(Launch {
            config,
            args,
            disable_dco: profile.disable_dco,
        })
    }

    /// Answer a challenge. A live one goes to the running session; for a
    /// dynamic one, returns the profile and secrets to connect again with.
    pub fn answer(&mut self, response: &str) -> Result<Option<(String, Credentials)>> {
        let waiting = self.status.state == ConnState::NeedsCredentials
            && self
                .status
                .request
                .as_ref()
                .is_some_and(|r| r.kind == InputKind::Challenge);
        if !waiting {
            bail!("Nothing is waiting for an answer.");
        }
        match self.pending.take() {
            Some(Pending::Live) => {
                if !self.session.as_ref().is_some_and(|s| s.answer(response)) {
                    bail!("The connection has ended.");
                }
                self.status.state = ConnState::Connecting;
                self.status.request = None;
                self.sync_firewall();
                self.publish();
                Ok(None)
            }
            Some(Pending::Restart {
                crv1: Some((state, user)),
            }) => {
                let id = self
                    .status
                    .profile_id
                    .clone()
                    .ok_or_else(|| anyhow!("no profile"))?;
                let mut creds = self.session_secrets.clone().unwrap_or_default();
                creds.username = user;
                creds.password = format!("CRV1::{state}::{response}");
                creds.response = None;
                Ok(Some((id, creds)))
            }
            other => {
                self.pending = other;
                bail!("Nothing is waiting for an answer.")
            }
        }
    }

    /// Stop the session, if any, and lift a kill-switch block.
    pub fn begin_disconnect(&mut self) -> Option<SessionHandle> {
        if self.session.is_none() && self.status.state == ConnState::NeedsCredentials {
            // Waiting for the user, who changed their mind.
            self.pending = None;
            self.session_secrets = None;
            self.status = Status {
                state: ConnState::Disconnected,
                profile_id: self.status.profile_id.take(),
                ..Status::default()
            };
            self.sync_firewall();
            self.publish();
            return None;
        }
        if self.blocked_after_drop {
            self.blocked_after_drop = false;
            self.status.error = None;
            self.sync_firewall();
            self.publish();
        }
        let handle = self.session.take()?;
        self.user_stopped = true;
        self.split.stop();
        self.stop_proxy();
        if self.platform.system {
            crate::dns::reset();
        }
        self.refresh_split_status();
        self.status.state = ConnState::Disconnecting;
        self.publish();
        Some(handle)
    }

    /// Remove our rules unless they're meant to outlive us.
    pub fn shutdown(&mut self) {
        if let Some(g) = self.gateway.take() {
            g.stop();
        }
        self.split.stop();
        self.stop_proxy();
        self.drop_dns();
        if self.settings.firewall != FirewallMode::Always {
            self.firewall.clear();
        }
    }

    fn plan(&self) -> Plan {
        let active = self.session.is_some() || self.status.state != ConnState::Disconnected;
        let block = match self.settings.firewall {
            FirewallMode::Off => false,
            FirewallMode::Always => true,
            FirewallMode::Auto => active || self.blocked_after_drop,
        };
        let connected = self.status.state == ConnState::Connected;
        let split = self.split.mode();
        Plan {
            block,
            iface: TUNNEL_IFACE.into(),
            connected,
            allow_lan: self.settings.allow_lan,
            block_ipv6: self.settings.block_ipv6,
            // Only once resolved uses the tunnel, and never in include
            // mode, where most lookups are meant to stay outside.
            dns_guard: self.settings.dns_leak_protection
                && self.dns_ready
                && split != Some(SplitMode::Include),
            daemon_cgroup: self.daemon_cgroup.clone(),
            resolver_cgroup: self.resolver_cgroup.clone(),
            server: active
                .then(|| self.status.server_ip.as_deref()?.parse().ok())
                .flatten(),
            remotes: if active && !connected {
                self.remotes.clone()
            } else {
                Vec::new()
            },
            persistent: self.settings.firewall == FirewallMode::Always,
            split,
        }
    }

    fn sync_firewall(&mut self) {
        self.sync_gateway();
        let plan = self.plan();
        if let Err(e) = self.firewall.apply(&plan) {
            warn!("{e:#}");
            self.status.error = Some(format!("Firewall: {e:#}"));
        }
        self.status.firewall_active = self.firewall.is_active();
        self.status.internet_blocked = plan.block && !plan.connected;
    }

    fn vpn_dns(&self) -> Vec<IpAddr> {
        match &self.settings.dns {
            DnsMode::Custom(list) => list.iter().filter_map(|s| s.parse().ok()).collect(),
            DnsMode::Vpn => self.pushed.0.clone(),
        }
    }

    /// The tunnel's DNS is gone, or about to go.
    fn drop_dns(&mut self) {
        self.dns_ready = false;
        if self.platform.system {
            crate::dns::reset();
        }
    }

    /// Point DNS at the tunnel (or at the split DNS proxy). Runs in the
    /// background and reports back through the event channel.
    fn apply_dns(&mut self) {
        let servers = self.vpn_dns();
        let search = self.pushed.1.clone();
        let (seq, events, system) = (self.seq, self.events.clone(), self.platform.system);
        let epoch = crate::dns::epoch();
        let proxy = self.dns_proxy.as_ref().map(|p| p.addr.ip());
        let split_mode = self.split.mode();
        let blocking = self.settings.blocking.active();
        let split_domains: Vec<String> = DomainList::new(
            &self
                .settings
                .split
                .hosts
                .iter()
                .filter_map(|h| Rule::parse(h).ok())
                .collect::<Vec<_>>(),
        )
        .routing_domains();
        if servers.is_empty() && proxy.is_none() {
            self.push_log("The server didn't push DNS servers; using the system's DNS.".into());
            self.drop_dns();
            self.status.dns_servers.clear();
            return;
        }
        tokio::spawn(async move {
            let shown: Vec<String> = servers.iter().map(ToString::to_string).collect();
            let mut direct = Vec::new();
            let result = if system {
                // Learn the physical resolvers before the tunnel takes over.
                direct = crate::dns::system_servers(TUNNEL_IFACE).await;
                let cfg = match (proxy, split_mode) {
                    // Include mode leaves other lookups outside, unless
                    // they have to pass the blocklists (the proxy then
                    // sends them to the physical network's resolvers).
                    (Some(p), Some(SplitMode::Include)) if !blocking => LinkDns {
                        servers: vec![p],
                        routing: split_domains,
                        search: Vec::new(),
                        default_route: false,
                    },
                    (Some(p), _) => LinkDns {
                        servers: vec![p],
                        routing: vec![".".into()],
                        search,
                        default_route: true,
                    },
                    (None, _) => LinkDns {
                        servers,
                        routing: vec![".".into()],
                        search,
                        default_route: true,
                    },
                };
                crate::dns::configure(TUNNEL_IFACE, &cfg, epoch)
                    .await
                    .map_err(|e| format!("{e:#}"))
            } else {
                Ok(())
            };
            let _ = events.send((
                seq,
                Event::DnsApplied {
                    servers: shown,
                    direct,
                    result,
                },
            ));
        });
    }

    fn on_event(&mut self, seq: u64, event: Event) {
        if let Event::Log(line) = &event {
            self.push_log(line.clone());
        }
        // Country lists don't belong to a session.
        if let Event::GeoLoaded {
            countries,
            networks,
        } = event
        {
            if countries == self.settings.split.countries {
                self.geo = (countries, networks);
                if let Err(e) = self.split.update(&self.settings.split, &self.geo.1) {
                    self.split_failed(e);
                }
                self.publish();
            }
            return;
        }
        if let Event::BlocklistLoaded { id, result } = event {
            if let Some(l) = self.lists.get_mut(&id) {
                l.status.loading = false;
                match result {
                    Ok(loaded) => {
                        l.status.domains = loaded.hashes.len();
                        l.status.updated_at = Some(loaded.updated_at);
                        l.status.error = loaded.stale;
                        l.hashes = Arc::new(loaded.hashes);
                    }
                    Err(e) => {
                        self.push_log(format!("Blocklist {id} couldn't load: {e}"));
                        if let Some(l) = self.lists.get_mut(&id) {
                            l.status.error = Some(e);
                        }
                    }
                }
                self.rebuild_filter();
            }
            self.publish();
            return;
        }
        if seq != self.seq {
            return;
        }
        match event {
            // The session is ending because it needs the user; its last
            // states don't matter.
            Event::State { .. } if matches!(self.pending, Some(Pending::Restart { .. })) => {}
            Event::State {
                name,
                tunnel_ip,
                server_ip,
            } => {
                match name.as_str() {
                    "CONNECTED" => {
                        self.status.state = ConnState::Connected;
                        self.status.auth_url = None;
                        self.status.request = None;
                        self.pending = None;
                        self.status.connected_since = Some(now());
                        self.status.tunnel_ip = tunnel_ip;
                        self.status.server_ip = server_ip;
                        self.status.error = None;
                        if let Some(id) = self.status.profile_id.clone() {
                            self.store.mark_connected(&id);
                        }
                        // The server's names are kept off the blocklists.
                        self.rebuild_filter();
                        self.load_blocklists();
                        self.sync_proxy();
                        if self.settings.split.enabled
                            && let Err(e) = self.start_split()
                        {
                            self.split_failed(e);
                        }
                        self.refresh_split_status();
                        self.apply_dns();
                    }
                    "EXITING" => self.status.state = ConnState::Disconnecting,
                    _ if self.status.state != ConnState::Disconnecting => {
                        // Includes RECONNECTING: the old DNS route is gone,
                        // and routes are rebuilt when the tunnel is back.
                        self.status.state = ConnState::Connecting;
                        self.status.connected_since = None;
                        self.drop_dns();
                        self.split.stop();
                        self.stop_proxy();
                        self.refresh_split_status();
                    }
                    _ => {}
                }
                self.status.detail = Some(name);
                self.sync_firewall();
                self.publish();
            }
            Event::Bytes { rx, tx } => {
                let t = Instant::now();
                if let Some((t0, rx0, tx0)) = self.last_bytes {
                    let secs = t.duration_since(t0).as_secs_f64().max(0.25);
                    self.status.rate_in = (rx.saturating_sub(rx0) as f64 / secs) as u64;
                    self.status.rate_out = (tx.saturating_sub(tx0) as f64 / secs) as u64;
                }
                self.last_bytes = Some((t, rx, tx));
                self.status.bytes_in = rx;
                self.status.bytes_out = tx;
                self.status.split_processes = self.split.apps_moved();
                self.publish();
            }
            Event::Log(line) => {
                if let Some(pushed) = crate::dns::parse_push(&line) {
                    self.pushed = pushed;
                    // The log and the state come through different pipes;
                    // if the push shows up after CONNECTED, apply it now.
                    if self.status.state == ConnState::Connected
                        && !self.dns_ready
                        && self.settings.dns == DnsMode::Vpn
                    {
                        self.proxy_dns();
                        self.apply_dns();
                    }
                }
            }
            Event::DnsApplied {
                servers,
                direct,
                result,
            } => {
                // The proxy is used even if resolved isn't: other lookups
                // are redirected to it.
                if !direct.is_empty() {
                    self.direct_dns = direct;
                }
                self.proxy_dns();
                self.split.prepare_domains();
                match result {
                    Ok(()) => {
                        self.dns_ready = self.status.state == ConnState::Connected;
                        self.status.dns_servers = servers;
                    }
                    Err(e) => {
                        warn!("DNS: {e}");
                        self.push_log(format!("Couldn't set the tunnel's DNS: {e}"));
                        self.dns_ready = false;
                    }
                }
                self.sync_firewall();
                self.publish();
            }
            Event::RoutesChanged => {
                self.split.network_changed();
                let (events, seq) = (self.events.clone(), self.seq);
                tokio::spawn(async move {
                    // The network's resolvers are set a moment after its
                    // routes.
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    let direct = crate::dns::system_servers(TUNNEL_IFACE).await;
                    let _ = events.send((seq, Event::DirectDns(direct)));
                });
            }
            Event::DirectDns(direct) => {
                if !direct.is_empty() && direct != self.direct_dns {
                    info!("split: the network's DNS is now {direct:?}");
                    self.direct_dns = direct;
                    self.proxy_dns();
                    self.split.prepare_domains();
                }
            }
            Event::Remotes(ips) => {
                self.remotes = ips;
                self.sync_firewall();
            }
            Event::GeoLoaded { .. } | Event::BlocklistLoaded { .. } => {}
            Event::NeedsInput {
                request,
                live,
                crv1,
            } => {
                if request.kind == InputKind::KeyPassphrase
                    && let Some(id) = self.status.profile_id.clone()
                {
                    self.store.set_key_encrypted(&id);
                }
                self.pending = Some(if live {
                    Pending::Live
                } else {
                    Pending::Restart { crv1 }
                });
                self.status.state = ConnState::NeedsCredentials;
                self.status.request = Some(request);
                self.status.error = None;
                self.publish();
            }
            Event::AuthUrl(url) => {
                self.push_log(format!("The server asks you to sign in at {url}"));
                self.status.auth_url = Some(url);
                self.publish();
            }
            Event::Fatal(msg) => {
                self.status.error = Some(msg);
                self.publish();
            }
            Event::Exited if matches!(self.pending, Some(Pending::Restart { .. })) => {
                // Waiting for the user; the firewall keeps blocking as if
                // we were still connecting.
                self.session = None;
                self.split.stop();
                self.stop_proxy();
                self.refresh_split_status();
                self.drop_dns();
                let keep = std::mem::take(&mut self.status);
                self.status = Status {
                    state: ConnState::NeedsCredentials,
                    profile_id: keep.profile_id,
                    request: keep.request,
                    ..Status::default()
                };
                self.sync_firewall();
                self.publish();
            }
            Event::Exited => {
                self.session = None;
                self.pending = None;
                self.session_secrets = None;
                self.split.stop();
                self.stop_proxy();
                let dropped = !self.user_stopped;
                let error = self.status.error.take().or_else(|| {
                    dropped.then(|| {
                        "The connection ended unexpectedly. See the log for details.".into()
                    })
                });
                self.blocked_after_drop = dropped && self.settings.firewall == FirewallMode::Auto;
                self.drop_dns();
                self.status = Status {
                    state: ConnState::Disconnected,
                    profile_id: self.status.profile_id.take(),
                    error,
                    ..Status::default()
                };
                self.sync_firewall();
                self.publish();
            }
        }
    }

    fn push_log(&mut self, line: String) {
        if self.log.len() == LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(line.clone());
        let _ = self.notices.send(Notice::Log(line));
    }

    fn publish(&self) {
        let _ = self.notices.send(Notice::Status(self.status()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Mock;
    use portal_core::SplitSettings;

    const CFG: &str = "client\nremote de-fra-02.example.net 1194\n";

    struct Fixture {
        mgr: Shared,
        rx: mpsc::UnboundedReceiver<Notice>,
        id: String,
        _dir: tempfile::TempDir,
    }

    async fn setup_with(cfg: &str, settings: Option<Settings>) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ProfileStore::open(dir.path().join("profiles")).unwrap();
        let id = store.import("de.ovpn", cfg).unwrap().id;
        let settings_path = dir.path().join("settings.json");
        if let Some(s) = settings {
            std::fs::write(&settings_path, serde_json::to_vec(&s).unwrap()).unwrap();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let platform = Platform {
            system: false,
            settings_path,
            geoip_dir: dir.path().join("geoip"),
            blocklist_dir: dir.path().join("blocklists"),
        };
        Fixture {
            mgr: Manager::spawn(store, Arc::new(Mock), tx, platform),
            rx,
            id,
            _dir: dir,
        }
    }

    async fn setup() -> Fixture {
        setup_with(CFG, None).await
    }

    async fn wait_for(
        rx: &mut mpsc::UnboundedReceiver<Notice>,
        f: impl Fn(&Status) -> bool,
    ) -> Status {
        loop {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let Notice::Status(s) = n
                && f(&s)
            {
                return s;
            }
        }
    }

    async fn connect(f: &mut Fixture) -> Status {
        let old = f
            .mgr
            .lock()
            .await
            .begin_connect(&f.id, &Credentials::default())
            .unwrap();
        assert!(old.is_none());
        f.mgr
            .lock()
            .await
            .finish_connect(&f.id, Credentials::default())
            .unwrap();
        wait_for(&mut f.rx, |s| {
            s.state == ConnState::Connected && !s.dns_servers.is_empty()
        })
        .await
    }

    #[tokio::test]
    async fn connects_and_disconnects() {
        let mut f = setup().await;
        let s = connect(&mut f).await;
        assert_eq!(s.tunnel_ip.as_deref(), Some("10.8.0.6"));
        assert_eq!(s.dns_servers, vec!["10.8.0.1"]);
        assert!(s.firewall_active, "Auto firewall is on while connected");
        assert!(!s.internet_blocked);
        assert!(!s.split_active);
        assert!(f.mgr.lock().await.profiles()[0].last_connected_at.is_some());

        let h = f.mgr.lock().await.begin_disconnect().unwrap();
        h.stop().await;
        let s = wait_for(&mut f.rx, |s| s.state == ConnState::Disconnected).await;
        assert_eq!(s.error, None);
        assert!(
            !s.firewall_active,
            "Auto firewall lifts after a normal disconnect"
        );
    }

    #[tokio::test]
    async fn kill_switch_holds_after_a_drop() {
        let mut f = setup().await;
        connect(&mut f).await;
        let mut m = f.mgr.lock().await;
        let seq = m.seq;
        m.session = None; // the backend went away on its own
        m.on_event(seq, Event::Exited);
        assert!(m.status().internet_blocked);
        assert!(m.status().error.is_some());
        assert!(m.begin_disconnect().is_none());
        assert!(!m.status().internet_blocked, "disconnect lifts the block");
    }

    #[tokio::test]
    async fn always_mode_blocks_while_disconnected() {
        let s = Settings {
            firewall: FirewallMode::Always,
            ..Settings::default()
        };
        let f = setup_with(CFG, Some(s)).await;
        let m = f.mgr.lock().await;
        assert!(m.status().internet_blocked);
        assert!(m.plan().block);
    }

    #[tokio::test]
    async fn blocklists_load_and_report() {
        let mut f = setup().await;
        let dir = f._dir.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ads.txt"), "ads.example\ntracker.example\n").unwrap();
        let s = Settings {
            blocking: portal_core::BlockingSettings {
                lists: vec!["ads".into()],
                ..Default::default()
            },
            ..Settings::default()
        };
        f.mgr.lock().await.set_settings(s).unwrap();
        let st = wait_for(&mut f.rx, |s| {
            s.blocklists.first().is_some_and(|b| b.domains > 0)
        })
        .await;
        assert_eq!(st.blocklists[0].id, "ads");
        assert_eq!(st.blocklists[0].domains, 2);
        assert!(!st.blocklists[0].loading);
        {
            let m = f.mgr.lock().await;
            assert!(m.filter.blocks("cdn.ads.example"));
            assert!(!m.filter.blocks("example.com"));
        }
        // Turning the list off frees it.
        f.mgr
            .lock()
            .await
            .set_settings(Settings::default())
            .unwrap();
        let mut m = f.mgr.lock().await;
        assert!(m.status().blocklists.is_empty());
        assert!(!m.filter.blocks("cdn.ads.example"));
        assert!(m.update_blocklists().is_err(), "nothing to update");
    }

    #[tokio::test]
    async fn custom_dns_and_settings_persist() {
        let mut f = setup().await;
        let new = Settings {
            dns: DnsMode::Custom(vec!["1.1.1.1".into()]),
            ..Settings::default()
        };
        f.mgr.lock().await.set_settings(new.clone()).unwrap();
        let s = connect(&mut f).await;
        assert_eq!(s.dns_servers, vec!["1.1.1.1"]);
        let path = f.mgr.lock().await.platform.settings_path.clone();
        assert_eq!(load_settings(&path), new);
        let bad = Settings {
            dns: DnsMode::Custom(vec!["nope".into()]),
            ..Settings::default()
        };
        assert!(f.mgr.lock().await.set_settings(bad).is_err());
        assert_eq!(
            f.mgr.lock().await.settings(),
            &new,
            "a rejected change leaves settings alone"
        );
    }

    #[tokio::test]
    async fn dns_guard_waits_for_tunnel_dns() {
        let mut f = setup().await;
        f.mgr
            .lock()
            .await
            .begin_connect(&f.id, &Credentials::default())
            .unwrap();
        assert!(!f.mgr.lock().await.plan().dns_guard);
        f.mgr
            .lock()
            .await
            .finish_connect(&f.id, Credentials::default())
            .unwrap();
        wait_for(&mut f.rx, |s| !s.dns_servers.is_empty()).await;
        assert!(f.mgr.lock().await.plan().dns_guard);
    }

    fn split(mode: SplitMode) -> Settings {
        Settings {
            split: SplitSettings {
                enabled: true,
                mode,
                hosts: vec!["*.ir".into()],
                ..SplitSettings::default()
            },
            ..Settings::default()
        }
    }

    #[tokio::test]
    async fn split_exclude_starts_with_the_tunnel_and_changes_live() {
        let mut f = setup_with(CFG, Some(split(SplitMode::Exclude))).await;
        let s = connect(&mut f).await;
        assert!(s.split_active);
        assert_eq!(f.mgr.lock().await.plan().split, Some(SplitMode::Exclude));

        // Turning it off and on again needs no reconnect in exclude mode.
        let off = Settings::default();
        let s = {
            f.mgr.lock().await.set_settings(off).unwrap();
            f.mgr.lock().await.status().clone()
        };
        assert!(!s.split_active && !s.split_needs_reconnect);
        f.mgr
            .lock()
            .await
            .set_settings(split(SplitMode::Exclude))
            .unwrap();
        assert!(f.mgr.lock().await.status().split_active);

        // Include mode needs OpenVPN without routes: reconnect.
        f.mgr
            .lock()
            .await
            .set_settings(split(SplitMode::Include))
            .unwrap();
        assert!(f.mgr.lock().await.status().split_needs_reconnect);
    }

    #[tokio::test]
    async fn split_include_disables_dns_guard() {
        let mut f = setup_with(CFG, Some(split(SplitMode::Include))).await;
        let s = connect(&mut f).await;
        assert!(s.split_active);
        let m = f.mgr.lock().await;
        assert!(m.session_include);
        assert!(!m.plan().dns_guard);
    }

    async fn start(f: &Fixture, creds: Credentials) {
        let mut m = f.mgr.lock().await;
        assert!(m.begin_connect(&f.id, &creds).unwrap().is_none());
        m.finish_connect(&f.id, creds).unwrap();
    }

    #[tokio::test]
    async fn answers_a_dynamic_challenge_by_reconnecting() {
        let mut f = setup_with(
            "client\nremote de-fra-02.example.net 1194\nauth-user-pass\n",
            Some(Settings {
                firewall: FirewallMode::Auto,
                ..Settings::default()
            }),
        )
        .await;
        let creds = Credentials {
            username: "challenge".into(),
            password: "pw".into(),
            ..Default::default()
        };
        start(&f, creds).await;
        let s = wait_for(&mut f.rx, |s| {
            s.state == ConnState::NeedsCredentials && f_session_gone(s)
        })
        .await;
        let req = s.request.unwrap();
        assert_eq!(req.kind, InputKind::Challenge);
        assert!(req.message.unwrap().contains("authenticator"));
        // Still blocking while we wait for the user.
        assert!(f.mgr.lock().await.plan().block);

        let restart = f.mgr.lock().await.answer("123456").unwrap();
        let (id, creds) = restart.unwrap();
        assert_eq!(creds.username, "challenge");
        assert_eq!(creds.password, "CRV1::mockstate::123456");
        start(&f, creds).await;
        assert_eq!(id, f.id);
        wait_for(&mut f.rx, |s| s.state == ConnState::Connected).await;
    }

    /// The `NeedsCredentials` status that's published once the session
    /// has fully ended carries no tunnel details.
    fn f_session_gone(s: &Status) -> bool {
        s.detail.is_none()
    }

    #[tokio::test]
    async fn asks_for_a_key_passphrase_and_remembers_it_is_needed() {
        let cfg = "client\nremote de-fra-02.example.net 1194\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAA\n</key>\n";
        let mut f = setup_with(cfg, None).await;
        start(&f, Credentials::default()).await;
        let s = wait_for(&mut f.rx, |s| s.state == ConnState::NeedsCredentials).await;
        assert_eq!(s.request.unwrap().kind, InputKind::KeyPassphrase);
        assert!(f.mgr.lock().await.profiles()[0].key_encrypted);

        // Cancelling from the prompt disconnects.
        assert!(f.mgr.lock().await.begin_disconnect().is_none());
        assert_eq!(f.mgr.lock().await.status().state, ConnState::Disconnected);

        let creds = Credentials {
            key_passphrase: Some("secret".into()),
            ..Default::default()
        };
        start(&f, creds).await;
        wait_for(&mut f.rx, |s| s.state == ConnState::Connected).await;
    }

    #[tokio::test]
    async fn live_challenge_keeps_the_session() {
        let mut f = setup_with(
            "client\nremote de-fra-02.example.net 1194\nauth-user-pass\n",
            None,
        )
        .await;
        let creds = Credentials {
            username: "pending".into(),
            password: "pw".into(),
            ..Default::default()
        };
        start(&f, creds).await;
        wait_for(&mut f.rx, |s| s.state == ConnState::NeedsCredentials).await;
        assert!(f.mgr.lock().await.answer("42").unwrap().is_none());
        wait_for(&mut f.rx, |s| s.state == ConnState::Connected).await;
        assert!(f.mgr.lock().await.answer("again").is_err());
    }

    #[tokio::test]
    async fn session_config_has_proxy_and_extra_options() {
        let cfg = "client\nremote de-fra-02.example.net 1194\nsocks-proxy old.example 1080\n";
        let f = setup_with(
            cfg,
            Some(Settings {
                connection_proxy: portal_core::ConnectionProxy {
                    kind: portal_core::ProxyKind::Http,
                    host: "proxy.lan".into(),
                    port: 3128,
                    auth: true,
                },
                ..Settings::default()
            }),
        )
        .await;
        let mut m = f.mgr.lock().await;
        m.update(
            &f.id,
            &ProfileEdit {
                disable_dco: Some(true),
                extra_directives: Some("mssfix 1400".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let l = m.launch(&f.id).unwrap();
        assert!(!l.config.contains("old.example"));
        assert!(l.config.contains("http-proxy proxy.lan 3128 auto\n"));
        assert!(l.config.ends_with("mssfix 1400\n"));
        assert!(l.disable_dco);
        assert!(portal_core::ovpn::sanitize(&l.config).is_ok());
    }

    #[tokio::test]
    async fn requires_credentials_for_user_pass_profiles() {
        let f = setup_with("client\nremote a.example\nauth-user-pass\n", None).await;
        let Err(err) = f
            .mgr
            .lock()
            .await
            .begin_connect(&f.id, &Credentials::default())
        else {
            panic!("connect without credentials should fail");
        };
        assert!(err.to_string().contains("username"));
    }

    #[tokio::test]
    async fn ignores_events_from_replaced_sessions() {
        let f = setup().await;
        let mut m = f.mgr.lock().await;
        m.begin_connect(&f.id, &Credentials::default()).unwrap();
        let stale = m.seq - 1;
        m.on_event(stale, Event::Exited);
        assert_eq!(m.status().state, ConnState::Connecting);
    }
}
