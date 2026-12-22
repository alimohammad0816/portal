//! Small DNS forwarder for split tunneling. systemd-resolved sends the
//! tunnel's lookups here; queries for split domains go to the resolver on
//! the side the traffic will use (so CDNs answer with nearby addresses),
//! and the answers' addresses are added to the split rules before the reply
//! goes back, so the first connection is already routed right. It also
//! answers names on the blocklists (see `crate::blocking`) itself, and runs
//! whenever split tunneling or blocking is on.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use portal_core::SplitMode;
use portal_core::split::DomainList;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use super::dnsmsg;
use super::net::{self, Side};
use crate::blocking::Filter;

/// Where the system's resolver sends the tunnel's lookups.
pub const LISTEN: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(127, 0, 0, 153), 53);
const TIMEOUT: Duration = Duration::from_secs(3);
/// Keep split addresses at least this long, however short the TTL: apps
/// (browsers, connection pools, Java, ...) reuse answers long after they
/// expire, and would then reach a split site through the tunnel.
const MIN_TTL: u32 = 3600;
const MAX_TTL: u32 = 6 * 3600;
/// How often to look the split names up again, well within `MIN_TTL`, so
/// addresses that are still current never leave the nft sets.
pub const REFRESH: Duration = Duration::from_secs(MIN_TTL as u64 / 3);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Split tunneling's mode, or `None` when it's off and the proxy only
    /// blocks.
    pub mode: Option<SplitMode>,
    pub domains: DomainList,
    /// Resolvers on the VPN side (pushed or custom).
    pub vpn: Vec<IpAddr>,
    /// The physical network's resolvers.
    pub direct: Vec<IpAddr>,
    /// The physical network has IPv6. Without it, excluded names get no
    /// IPv6 addresses: only the tunnel could reach those.
    pub direct_v6: bool,
    pub upstream_port: u16,
    pub filter: Arc<Filter>,
}

pub type SharedConfig = Arc<RwLock<ProxyConfig>>;

/// Where answers for split domains are recorded.
#[derive(Clone)]
pub enum Sink {
    /// The kernel's split rules.
    System,
    #[cfg(test)]
    Test(tokio::sync::mpsc::UnboundedSender<Vec<(IpAddr, u32)>>),
}

impl Sink {
    async fn add(&self, entries: Vec<(IpAddr, u32)>) {
        match self {
            Sink::System => {
                if let Err(e) = net::add_dynamic_async(entries).await {
                    warn!("adding split addresses: {e:#}");
                }
            }
            #[cfg(test)]
            Sink::Test(tx) => {
                let _ = tx.send(entries);
            }
        }
    }
}

/// How many recent answers to keep for names that aren't split (yet).
const RECENT_MAX: usize = 4096;

/// How many addresses to keep per name; CDNs hand out different ones
/// every time.
const RECENT_ADDRS: usize = 64;
/// How many recently used names to look up again ahead of apps.
const PREPARE_MAX: usize = 128;
/// Firefox turns off its built-in DNS over HTTPS, which would hide lookups
/// from the split rules, when this name has no addresses. (Not if the user
/// chose a DoH server themselves.)
const DOH_CANARY: &str = "use-application-dns.net";

pub type SharedLearned = Arc<Mutex<Learned>>;

/// What the proxy remembers about answers. Outlives the proxy, so apps'
/// cached addresses are still split after a reconnect or a change of
/// location.
#[derive(Debug, Default)]
pub struct Learned {
    /// Which split names each address in the nft sets was learned for, and
    /// until when, so a domain's addresses can leave the sets as soon as
    /// its rule is removed instead of when their timeout runs out.
    split: HashMap<IpAddr, HashMap<String, Instant>>,
    /// Recent answers for every name. Apps keep using addresses they looked
    /// up before a domain was listed; this is where those are found.
    /// (resolved doesn't cache answers from this proxy: it's on localhost.)
    recent: HashMap<String, HashMap<IpAddr, Instant>>,
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn secs_left(until: Instant, now: Instant) -> u32 {
    u32::try_from(until.saturating_duration_since(now).as_secs()).unwrap_or(MAX_TTL)
}

impl Learned {
    fn remember(&mut self, name: &str, entries: &[(IpAddr, u32)], now: Instant) {
        let name = normalize(name);
        if self.recent.len() >= RECENT_MAX && !self.recent.contains_key(&name) {
            self.recent.retain(|_, ips| ips.values().any(|u| *u > now));
            if self.recent.len() >= RECENT_MAX
                && let Some(oldest) = self
                    .recent
                    .iter()
                    .min_by_key(|(_, ips)| ips.values().max().copied())
                    .map(|(n, _)| n.clone())
            {
                self.recent.remove(&oldest);
            }
        }
        let ips = self.recent.entry(name).or_default();
        ips.retain(|_, until| *until > now);
        for (ip, secs) in entries {
            let until = now + Duration::from_secs(u64::from(*secs));
            let slot = ips.entry(*ip).or_insert(until);
            *slot = (*slot).max(until);
        }
        while ips.len() > RECENT_ADDRS
            && let Some(first) = ips.iter().min_by_key(|(_, u)| **u).map(|(ip, _)| *ip)
        {
            ips.remove(&first);
        }
    }

    /// Recently answered addresses of names `domains` matches, with the
    /// seconds they stay valid.
    fn recent_matching(&self, domains: &DomainList, now: Instant) -> Vec<(String, IpAddr, u32)> {
        self.recent
            .iter()
            .filter(|(n, _)| domains.matches(n))
            .flat_map(|(n, ips)| {
                ips.iter()
                    .filter(|(_, until)| **until > now)
                    .map(move |(ip, until)| (n.clone(), *ip, secs_left(*until, now).max(MIN_TTL)))
            })
            .collect()
    }

    /// Record split addresses. Returns them with the time each one has to
    /// stay in the nft sets, which an earlier answer may have made longer.
    fn add(&mut self, name: &str, entries: &[(IpAddr, u32)], now: Instant) -> Vec<(IpAddr, u32)> {
        let name = normalize(name);
        for (ip, secs) in entries {
            let until = now + Duration::from_secs(u64::from(*secs));
            let slot = self
                .split
                .entry(*ip)
                .or_default()
                .entry(name.clone())
                .or_insert(until);
            *slot = (*slot).max(until);
        }
        entries
            .iter()
            .map(|(ip, secs)| {
                let until = self.split.get(ip).and_then(|n| n.values().max());
                (*ip, until.map_or(*secs, |u| secs_left(*u, now).max(*secs)))
            })
            .collect()
    }

    /// Live addresses learned for any name `domains` matches.
    fn matching(&self, domains: &DomainList, now: Instant) -> Vec<IpAddr> {
        self.split
            .iter()
            .filter(|(_, names)| {
                names
                    .iter()
                    .any(|(n, until)| *until > now && domains.matches(n))
            })
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// Forget names that `domains` no longer lists and return the addresses
    /// that are left without any, which should leave the nft sets now.
    /// Addresses whose entries already timed out are dropped silently.
    fn prune(&mut self, domains: &DomainList, now: Instant) -> Vec<IpAddr> {
        let mut gone = Vec::new();
        self.split.retain(|ip, names| {
            names.retain(|_, until| *until > now);
            if names.is_empty() {
                return false;
            }
            names.retain(|name, _| domains.matches(name));
            if names.is_empty() {
                gone.push(*ip);
                return false;
            }
            true
        });
        gone
    }
}

struct Route {
    /// Resolvers to try in order, with the side to ask each on.
    upstreams: Vec<(IpAddr, Side)>,
    record: bool,
}

fn route_for(cfg: &ProxyConfig, name: Option<&str>) -> Route {
    let with = |ips: &[IpAddr], side| ips.iter().map(|ip| (*ip, side)).collect::<Vec<_>>();
    let listed = name.is_some_and(|n| cfg.domains.matches(n));
    // Resolvers for the name's side first. The others stand in when there
    // are none; for excluded names also when they don't answer, since any
    // address is better than none and the traffic goes around either way.
    let (upstreams, record) = match (cfg.mode, listed) {
        (None, _) => (with(&cfg.vpn, Side::Default), false),
        (Some(SplitMode::Exclude), true) => {
            let mut u = with(&cfg.direct, Side::Direct);
            u.extend(with(&cfg.vpn, Side::Default));
            (u, true)
        }
        (Some(SplitMode::Exclude), false) => (with(&cfg.vpn, Side::Default), false),
        (Some(SplitMode::Include), true) => (with(&cfg.vpn, Side::Tunnel), true),
        (Some(SplitMode::Include), false) if !cfg.direct.is_empty() => {
            (with(&cfg.direct, Side::Default), false)
        }
        (Some(SplitMode::Include), false) => (with(&cfg.vpn, Side::Default), false),
    };
    if !upstreams.is_empty() {
        return Route { upstreams, record };
    }
    // The server pushed no resolvers: fall back to the physical network's.
    let side = if cfg.mode == Some(SplitMode::Exclude) {
        Side::Direct
    } else {
        Side::Default
    };
    Route {
        upstreams: with(&cfg.direct, side),
        record,
    }
}

/// Lookups answered with "no such records" for split tunneling's sake.
fn hidden(cfg: &ProxyConfig, name: Option<&str>, qtype: Option<u16>) -> bool {
    let Some(name) = name else { return false };
    (cfg.mode.is_some() && !cfg.domains.is_empty() && name == DOH_CANARY)
        || (cfg.mode == Some(SplitMode::Exclude)
            && !cfg.direct_v6
            && qtype == Some(dnsmsg::TYPE_AAAA)
            && cfg.domains.matches(name))
}

/// The proxy of the last connection may take a moment to let go of the port.
fn bind<T>(open: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..20 {
        match open() {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                std::thread::sleep(Duration::from_millis(25));
            }
            r => return r,
        }
    }
    open()
}

fn socket(kind: Type, proto: Protocol, target: &SocketAddr, side: Side) -> Result<Socket> {
    let s = Socket::new(Domain::for_address(*target), kind, Some(proto))?;
    net::prepare_socket(&s, target.ip(), side)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

async fn ask_udp(query: &[u8], target: SocketAddr, side: Side) -> Result<Vec<u8>> {
    let s = socket(Type::DGRAM, Protocol::UDP, &target, side)?;
    let sock = UdpSocket::from_std(s.into())?;
    sock.connect(target).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = tokio::time::timeout(TIMEOUT, sock.recv(&mut buf)).await??;
        if n >= 2 && buf[..2] == query[..2] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn ask_tcp(query: &[u8], target: SocketAddr, side: Side) -> Result<Vec<u8>> {
    let s = socket(Type::STREAM, Protocol::TCP, &target, side)?;
    match s.connect(&target.into()) {
        Ok(()) => {}
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e.into()),
    }
    let mut stream = TcpStream::from_std(std::net::TcpStream::from(s))?;
    tokio::time::timeout(TIMEOUT, stream.writable()).await??;
    if let Some(e) = stream.take_error()? {
        return Err(e.into());
    }
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(query).await?;
    let len = tokio::time::timeout(TIMEOUT, stream.read_u16()).await?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf)).await??;
    Ok(buf)
}

/// Shared by the proxy's tasks.
#[derive(Clone)]
struct Ctx {
    cfg: SharedConfig,
    learned: SharedLearned,
    sink: Sink,
    blocked: Arc<AtomicU64>,
}

/// Forward one query and record split answers; answer blocked names
/// directly. Always produces a reply.
async fn resolve(query: &[u8], tcp: bool, ctx: &Ctx) -> Option<Vec<u8>> {
    let (cfg, learned, sink) = (&ctx.cfg, &ctx.learned, &ctx.sink);
    let name = dnsmsg::question_name(query);
    let (route, port, filter, hide) = {
        let c = cfg.read().ok()?;
        (
            route_for(&c, name.as_deref()),
            c.upstream_port,
            c.filter.clone(),
            hidden(&c, name.as_deref(), dnsmsg::question_type(query)),
        )
    };
    if name.as_deref().is_some_and(|n| filter.blocks(n)) {
        debug!("blocked {name:?}");
        ctx.blocked.fetch_add(1, Ordering::Relaxed);
        return dnsmsg::blocked(query);
    }
    if hide {
        return dnsmsg::no_records(query);
    }
    for (up, side) in &route.upstreams {
        let target = SocketAddr::new(*up, port);
        let reply = if tcp {
            ask_tcp(query, target, *side).await
        } else {
            ask_udp(query, target, *side).await
        };
        match reply {
            Ok(r) => {
                // A harmless name can be an alias for a tracker's.
                if !filter.is_empty() && dnsmsg::cname_targets(&r).iter().any(|t| filter.blocks(t))
                {
                    debug!("blocked {name:?} (CNAME)");
                    ctx.blocked.fetch_add(1, Ordering::Relaxed);
                    return dnsmsg::blocked(query);
                }
                let mut addrs: Vec<(IpAddr, u32)> = dnsmsg::answer_addresses(&r)
                    .into_iter()
                    .map(|(ip, ttl)| (ip, ttl.clamp(MIN_TTL, MAX_TTL)))
                    .collect();
                if let (Some(n), false) = (&name, addrs.is_empty())
                    && let Ok(mut l) = learned.lock()
                {
                    let now = Instant::now();
                    l.remember(n, &addrs, now);
                    if route.record {
                        addrs = l.add(n, &addrs, now);
                    }
                }
                if route.record && !addrs.is_empty() {
                    debug!("split {:?}: {addrs:?}", name);
                    sink.add(addrs).await;
                }
                return Some(r);
            }
            Err(e) => debug!("{target} for {name:?}: {e:#}"),
        }
    }
    dnsmsg::servfail(query)
}

pub struct Proxy {
    pub config: SharedConfig,
    learned: SharedLearned,
    blocked: Arc<AtomicU64>,
    ctx: Ctx,
    tasks: Vec<JoinHandle<()>>,
    pub addr: SocketAddr,
}

impl Proxy {
    /// Bind and start serving. Must run inside the tokio runtime.
    pub fn start(
        addr: SocketAddr,
        config: ProxyConfig,
        sink: Sink,
        learned: SharedLearned,
    ) -> Result<Proxy> {
        let std_udp = bind(|| std::net::UdpSocket::bind(addr))
            .with_context(|| format!("binding {addr}/udp"))?;
        std_udp.set_nonblocking(true)?;
        let addr = std_udp.local_addr()?;
        let std_tcp = bind(|| std::net::TcpListener::bind(addr))
            .with_context(|| format!("binding {addr}/tcp"))?;
        std_tcp.set_nonblocking(true)?;
        let udp = Arc::new(UdpSocket::from_std(std_udp)?);
        let tcp = TcpListener::from_std(std_tcp)?;
        let config = Arc::new(RwLock::new(config));
        let blocked = Arc::new(AtomicU64::new(0));
        let ctx = Ctx {
            cfg: config.clone(),
            learned: learned.clone(),
            sink,
            blocked: blocked.clone(),
        };

        let c = ctx.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                    continue;
                };
                if n < 12 {
                    continue;
                }
                let query = buf[..n].to_vec();
                // A lookup still waiting for its answer mustn't keep the port
                // from the next connection's proxy.
                let (udp, c) = (Arc::downgrade(&udp), c.clone());
                tokio::spawn(async move {
                    if let Some(r) = resolve(&query, false, &c).await
                        && let Some(udp) = udp.upgrade()
                    {
                        let _ = udp.send_to(&r, from).await;
                    }
                });
            }
        });

        let c = ctx.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = tcp.accept().await else {
                    continue;
                };
                let c = c.clone();
                tokio::spawn(async move {
                    while let Ok(Ok(len)) =
                        tokio::time::timeout(Duration::from_secs(10), conn.read_u16()).await
                    {
                        let mut q = vec![0u8; len as usize];
                        if conn.read_exact(&mut q).await.is_err() || q.len() < 12 {
                            break;
                        }
                        let Some(r) = resolve(&q, true, &c).await else {
                            break;
                        };
                        if conn
                            .write_all(&(r.len() as u16).to_be_bytes())
                            .await
                            .is_err()
                            || conn.write_all(&r).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        Ok(Proxy {
            config,
            learned,
            blocked,
            ctx,
            tasks: vec![udp_task, tcp_task],
            addr,
        })
    }

    pub fn update(&self, f: impl FnOnce(&mut ProxyConfig)) {
        if let Ok(mut c) = self.config.write() {
            f(&mut c);
        }
    }

    /// Change the split domains. Returns the addresses learned only for
    /// domains that are no longer listed; the caller removes them from the
    /// nft sets so those sites stop being split right away.
    pub fn set_domains(&self, domains: DomainList) -> Vec<IpAddr> {
        let gone = match self.learned.lock() {
            Ok(mut l) => l.prune(&domains, Instant::now()),
            Err(_) => Vec::new(),
        };
        self.update(|c| c.domains = domains);
        gone
    }

    /// Split the addresses apps already looked up for `domains` before they
    /// were listed, as if they had just been asked. Returns the entries for
    /// the nft sets.
    pub fn seed(&self, domains: &DomainList) -> Vec<(IpAddr, u32)> {
        let Ok(c) = self.config.read() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut out = Vec::new();
        if let Ok(mut l) = self.learned.lock() {
            for (name, ip, secs) in l.recent_matching(domains, now) {
                if c.domains.matches(&name) {
                    out.extend(l.add(&name, &[(ip, secs)], now));
                }
            }
        }
        out
    }

    /// Look up `domains` now, so their addresses are split before an app
    /// uses one it knew from before the VPN was up. Wildcards can't be
    /// listed, so for those it's `www.` and the names used recently.
    pub fn prepare(&self, domains: &DomainList) {
        let v6 = match self.config.read() {
            Ok(c) if c.mode.is_some() => c.mode == Some(SplitMode::Include) || c.direct_v6,
            _ => return,
        };
        let mut names: Vec<String> = self
            .learned
            .lock()
            .map(|l| l.recent.keys().cloned().collect())
            .unwrap_or_default();
        for d in domains.routing_domains() {
            if d.contains('.') {
                names.push(format!("www.{d}"));
            }
            names.push(d);
        }
        // Listed names come last in the list but matter most.
        names.reverse();
        names.retain(|n| domains.matches(n));
        names.truncate(PREPARE_MAX);
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            for batch in names.chunks(8) {
                let mut lookups = tokio::task::JoinSet::new();
                for n in batch {
                    for qtype in [dnsmsg::TYPE_A, dnsmsg::TYPE_AAAA] {
                        if qtype == dnsmsg::TYPE_AAAA && !v6 {
                            continue;
                        }
                        let (q, ctx) = (dnsmsg::query(0x5470, n, qtype), ctx.clone());
                        lookups.spawn(async move { resolve(&q, false, &ctx).await });
                    }
                }
                while lookups.join_next().await.is_some() {}
            }
        });
    }

    /// Addresses currently split because of a name `domains` matches.
    pub fn learned_for(&self, domains: &DomainList) -> Vec<IpAddr> {
        self.learned
            .lock()
            .map(|l| l.matching(domains, Instant::now()))
            .unwrap_or_default()
    }

    /// Lookups blocked since the proxy started.
    pub fn blocked(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dnsmsg::tests::{answer, query};
    use super::*;
    use portal_core::split::Rule;
    use tokio::sync::mpsc;

    /// A fake upstream that answers every query with `addr`.
    async fn upstream(addr: [u8; 4]) -> (u16, JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let t = tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let r = answer(&buf[..n], &[addr], 30);
                sock.send_to(&r, from).await.unwrap();
            }
        });
        (port, t)
    }

    #[tokio::test]
    async fn records_only_split_domains() {
        let (port, _up) = upstream([93, 184, 216, 34]).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let rules = [Rule::parse("*.ir").unwrap()];
        let cfg = ProxyConfig {
            mode: Some(SplitMode::Exclude),
            domains: DomainList::new(&rules),
            filter: Arc::default(),
            // Both sides point at the fake upstream; choosing a side needs root, so
            // the direct side is left empty here.
            vpn: vec!["127.0.0.1".parse().unwrap()],
            direct: vec![],
            direct_v6: true,
            upstream_port: port,
        };
        let proxy = Proxy::start(
            "127.0.0.1:0".parse().unwrap(),
            cfg,
            Sink::Test(tx),
            SharedLearned::default(),
        )
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(proxy.addr).await.unwrap();

        let mut buf = vec![0u8; 512];
        client.send(&query(1, "www.snapp.ir")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(
            dnsmsg::answer_addresses(&buf[..n])[0].0,
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );
        let recorded = rx.recv().await.unwrap();
        assert_eq!(recorded, vec![("93.184.216.34".parse().unwrap(), MIN_TTL)]);

        client.send(&query(2, "example.com")).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        assert!(rx.try_recv().is_err(), "unlisted domains aren't recorded");
        // ...but remembered: listing example.com later splits what the app
        // already holds.
        proxy.set_domains(DomainList::new(&[
            Rule::parse("*.ir").unwrap(),
            Rule::parse("example.com").unwrap(),
        ]));
        assert_eq!(
            proxy.seed(&DomainList::new(&[Rule::parse("example.com").unwrap()])),
            vec![("93.184.216.34".parse().unwrap(), MIN_TTL)]
        );

        // Rules change live. The fake upstream gives every name the same
        // address, which example.com still claims, so it stays split...
        let gone = proxy.set_domains(DomainList::new(&[Rule::parse("example.com").unwrap()]));
        assert!(gone.is_empty());
        // ...until no listed name claims it.
        let gone = proxy.set_domains(DomainList::new(&[Rule::parse("other.org").unwrap()]));
        assert_eq!(gone, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        // A plain name is exact; its subdomains need the wildcard.
        proxy.set_domains(DomainList::new(&[Rule::parse("example.com").unwrap()]));
        client.send(&query(3, "a.example.com")).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        assert!(rx.try_recv().is_err());
        proxy.set_domains(DomainList::new(&[Rule::parse("*.example.com").unwrap()]));
        client.send(&query(4, "a.example.com")).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        assert!(rx.recv().await.is_some());
        proxy.stop();
    }

    /// Reconnecting starts a new proxy while old lookups still wait.
    #[tokio::test(flavor = "multi_thread")]
    async fn frees_the_port_with_lookups_in_flight() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = |addr: SocketAddr| {
            let cfg = ProxyConfig {
                mode: None,
                domains: DomainList::default(),
                vpn: vec!["127.0.0.1".parse().unwrap()],
                direct: vec![],
                direct_v6: false,
                upstream_port: silent.local_addr().unwrap().port(),
                filter: Default::default(),
            };
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            Proxy::start(addr, cfg, Sink::Test(tx), SharedLearned::default())
        };
        let first = start("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&query(1, "example.org"), first.addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        silent.recv_from(&mut buf).await.unwrap();
        first.stop();
        start(first.addr).unwrap();
    }

    #[tokio::test]
    async fn answers_servfail_when_upstreams_fail() {
        let cfg = ProxyConfig {
            mode: Some(SplitMode::Exclude),
            filter: Arc::default(),
            domains: DomainList::default(),
            vpn: vec!["127.0.0.1".parse().unwrap()],
            direct: vec![],
            direct_v6: true,
            upstream_port: 9, // discard: nothing answers
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let proxy = Proxy::start(
            "127.0.0.1:0".parse().unwrap(),
            cfg,
            Sink::Test(tx),
            SharedLearned::default(),
        )
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(proxy.addr).await.unwrap();
        client.send(&query(5, "x.example")).await.unwrap();
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(8), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[3] & 0x0f, 2);
        assert_eq!(&buf[..2], &5u16.to_be_bytes());
        assert!(n > 12);
        proxy.stop();
    }

    #[tokio::test]
    async fn answers_blocked_names_itself() {
        let (port, _up) = upstream([93, 184, 216, 34]).await;
        let settings = portal_core::BlockingSettings {
            lists: vec!["ads".into()],
            ..Default::default()
        };
        let list = crate::blocking::parse("ads.example\n");
        let cfg = ProxyConfig {
            mode: None,
            domains: DomainList::default(),
            vpn: vec!["127.0.0.1".parse().unwrap()],
            direct: vec![],
            direct_v6: true,
            upstream_port: port,
            filter: Arc::new(Filter::new([list.as_slice()], &settings, vec![])),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let proxy = Proxy::start(
            "127.0.0.1:0".parse().unwrap(),
            cfg,
            Sink::Test(tx),
            SharedLearned::default(),
        )
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(proxy.addr).await.unwrap();
        let mut buf = vec![0u8; 512];
        client.send(&query(1, "cdn.ads.example")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(
            dnsmsg::answer_addresses(&buf[..n]),
            vec![("0.0.0.0".parse().unwrap(), 10)]
        );
        client.send(&query(2, "example.com")).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(
            dnsmsg::answer_addresses(&buf[..n])[0].0,
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );
        assert_eq!(proxy.blocked(), 1);
        assert!(
            rx.try_recv().is_err(),
            "nothing is split without split tunneling"
        );
        proxy.stop();
    }

    #[test]
    fn prune_forgets_only_unlisted_names() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let list = |r: &[&str]| {
            DomainList::new(
                &r.iter()
                    .map(|r| Rule::parse(r).unwrap())
                    .collect::<Vec<_>>(),
            )
        };
        let now = Instant::now();
        let mut l = Learned::default();
        l.add("sabtira.ir.", &[(ip("46.36.99.104"), 300)], now);
        // A CDN address shared by a listed and an unlisted name.
        l.add("www.snapp.ir", &[(ip("2.144.1.1"), 300)], now);
        l.add("digikala.com", &[(ip("2.144.1.1"), 300)], now);
        // Already timed out in the kernel: nothing to delete.
        l.add("old.ir", &[(ip("5.5.5.5"), 60)], now);

        let later = now + Duration::from_secs(120);
        let mut gone = l.prune(&list(&["digikala.com"]), later);
        gone.sort();
        assert_eq!(gone, vec![ip("46.36.99.104")]);
        // digikala.com still holds the shared address.
        assert!(l.prune(&list(&["digikala.com"]), later).is_empty());
        assert_eq!(l.matching(&list(&["*.com"]), later), vec![ip("2.144.1.1")]);
        assert!(
            l.matching(&list(&["*.ir"]), later).is_empty(),
            "pruned names don't count"
        );
        assert_eq!(l.prune(&list(&[]), later), vec![ip("2.144.1.1")]);
        assert!(l.split.is_empty());
    }

    #[test]
    fn routes_by_mode() {
        let rules = [Rule::parse("*.ir").unwrap()];
        let mut cfg = ProxyConfig {
            mode: Some(SplitMode::Exclude),
            filter: Arc::default(),
            domains: DomainList::new(&rules),
            vpn: vec!["10.8.0.1".parse().unwrap()],
            direct: vec!["192.168.1.1".parse().unwrap()],
            direct_v6: false,
            upstream_port: 53,
        };
        let r = route_for(&cfg, Some("snapp.ir"));
        assert_eq!(
            (r.upstreams[0].0.to_string(), r.upstreams[0].1, r.record),
            ("192.168.1.1".into(), Side::Direct, true)
        );
        let r = route_for(&cfg, Some("google.com"));
        assert_eq!(
            (r.upstreams[0].0.to_string(), r.upstreams[0].1, r.record),
            ("10.8.0.1".into(), Side::Default, false)
        );
        cfg.mode = Some(SplitMode::Exclude);
        assert_eq!(
            route_for(&cfg, Some("snapp.ir")).upstreams[1],
            ("10.8.0.1".parse().unwrap(), Side::Default),
            "the VPN's resolvers stand in when the network's don't answer"
        );
        cfg.mode = Some(SplitMode::Include);
        let r = route_for(&cfg, Some("snapp.ir"));
        assert_eq!(
            (r.upstreams[0].0.to_string(), r.upstreams[0].1, r.record),
            ("10.8.0.1".into(), Side::Tunnel, true)
        );
        // Blocking only: everything goes to the VPN's resolvers, as usual.
        cfg.mode = None;
        let r = route_for(&cfg, Some("snapp.ir"));
        assert_eq!(
            (r.upstreams[0].0.to_string(), r.upstreams[0].1, r.record),
            ("10.8.0.1".into(), Side::Default, false)
        );
    }

    fn cfg(port: u16, hosts: &[&str]) -> ProxyConfig {
        let rules: Vec<Rule> = hosts.iter().map(|h| Rule::parse(h).unwrap()).collect();
        ProxyConfig {
            mode: Some(SplitMode::Exclude),
            filter: Arc::default(),
            domains: DomainList::new(&rules),
            vpn: vec!["127.0.0.1".parse().unwrap()],
            direct: vec![],
            direct_v6: false,
            upstream_port: port,
        }
    }

    #[test]
    fn hides_ipv6_only_the_tunnel_could_reach() {
        let mut c = cfg(53, &["*.ir"]);
        let aaaa = Some(dnsmsg::TYPE_AAAA);
        assert!(hidden(&c, Some("snapp.ir"), aaaa));
        assert!(!hidden(&c, Some("snapp.ir"), Some(dnsmsg::TYPE_A)));
        assert!(!hidden(&c, Some("google.com"), aaaa));
        assert!(hidden(&c, Some(DOH_CANARY), Some(dnsmsg::TYPE_A)));
        c.direct_v6 = true;
        assert!(!hidden(&c, Some("snapp.ir"), aaaa));
        c.direct_v6 = false;
        c.mode = Some(SplitMode::Include);
        assert!(!hidden(&c, Some("snapp.ir"), aaaa));
        c.mode = None;
        assert!(!hidden(&c, Some(DOH_CANARY), Some(dnsmsg::TYPE_A)));
    }

    /// A new connection (or location) starts a new proxy; addresses apps
    /// still hold from the last one must be split from the start.
    #[tokio::test]
    async fn remembers_addresses_across_connections() {
        let (port, _up) = upstream([2, 144, 1, 1]).await;
        let learned = SharedLearned::default();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let start = || {
            Proxy::start(
                "127.0.0.1:0".parse().unwrap(),
                cfg(port, &["*.snapp.ir"]),
                Sink::Test(tx.clone()),
                learned.clone(),
            )
            .unwrap()
        };
        let first = start();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(first.addr).await.unwrap();
        client.send(&query(1, "api.snapp.ir")).await.unwrap();
        client.recv(&mut [0; 512]).await.unwrap();
        rx.recv().await.unwrap();
        first.set_domains(DomainList::default());
        first.stop();

        let second = start();
        let listed = DomainList::new(&[Rule::parse("*.snapp.ir").unwrap()]);
        assert_eq!(
            second.seed(&listed),
            vec![("2.144.1.1".parse().unwrap(), MIN_TTL)]
        );
        // Looked up again on its own: api.snapp.ir (used before) and www.
        second.prepare(&listed);
        for _ in 0..2 {
            let got = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
            assert_eq!(got.unwrap().unwrap()[0].0.to_string(), "2.144.1.1");
        }
        second.stop();
    }

    #[test]
    fn a_shorter_answer_never_shortens_an_entry() {
        let ip: IpAddr = "5.5.5.5".parse().unwrap();
        let now = Instant::now();
        let mut l = Learned::default();
        assert_eq!(l.add("a.ir", &[(ip, 9000)], now), vec![(ip, 9000)]);
        assert_eq!(l.add("b.ir", &[(ip, MIN_TTL)], now), vec![(ip, 9000)]);
    }

    #[test]
    fn remembers_rotating_addresses() {
        let now = Instant::now();
        let mut l = Learned::default();
        for i in 0..100u8 {
            let ip = IpAddr::from([5, 5, 5, i]);
            l.remember("cdn.ir", &[(ip, MIN_TTL + u32::from(i))], now);
        }
        let list = DomainList::new(&[Rule::parse("cdn.ir").unwrap()]);
        let got = l.recent_matching(&list, now);
        assert_eq!(got.len(), RECENT_ADDRS);
        assert!(
            got.iter()
                .any(|(_, ip, _)| *ip == IpAddr::from([5, 5, 5, 99]))
        );
    }
}
