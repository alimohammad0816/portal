//! macOS side of split tunneling. Split destinations get routes of their
//! own: through the physical gateway in exclude mode, into the tunnel in
//! include mode. Being more specific than the VPN's `0/1` routes, they win,
//! and apps get the right source address from the start.
//!
//! Routes alone could let split traffic slip: they vanish with the network
//! they belong to. So the packet filter refuses split destinations on the
//! wrong side (`firewall::pf`), and `watch` reports network changes for
//! `sync_direct` to put the routes back.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CStr;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portal_core::SplitMode;
use portal_core::split::Rule;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::rtmsg::{self, Dest, Gateway, Hop, RTM_ADD, RTM_DELETE, Route};
use super::{Direct, Side, Spec};
use crate::firewall::pf;

/// Wait for a burst of changes to settle.
const SETTLE: Duration = Duration::from_millis(500);
/// Look at the network this often even if nothing was reported: the kernel
/// drops notifications when a lot happens at once.
const RECHECK: Duration = Duration::from_secs(20);

struct State {
    spec: Spec,
    tunnel: u16,
    /// Listed networks.
    listed: Vec<Dest>,
    /// Looked-up addresses, and until when they're split.
    dynamic: HashMap<IpAddr, Instant>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Interfaces for the daemon's own sockets.
#[derive(Debug, Clone, Copy, Default)]
struct Sides {
    tunnel: Option<u16>,
    direct_v4: Option<u16>,
    direct_v6: Option<u16>,
    /// The VPN carries the default traffic of the family.
    default_v4: bool,
    default_v6: bool,
}

static SIDES: RwLock<Sides> = RwLock::new(Sides {
    tunnel: None,
    direct_v4: None,
    direct_v6: None,
    default_v4: false,
    default_v6: false,
});

// -------------------------------------------------------------- interfaces --

/// An address of this computer.
#[derive(Debug, Clone)]
pub struct Address {
    pub iface: String,
    pub ip: IpAddr,
    pub prefix: u8,
    pub point_to_point: bool,
}

pub fn addresses() -> Result<Vec<Address>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills in a list that stays valid until freeifaddrs.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(Error::last_os_error()).context("getifaddrs");
    }
    // SAFETY: `sa` is null or points at a socket address of its family.
    let ip = |sa: *const libc::sockaddr| -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        unsafe {
            match i32::from((*sa).sa_family) {
                libc::AF_INET => {
                    let a = &*sa.cast::<libc::sockaddr_in>();
                    Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
                }
                libc::AF_INET6 => {
                    let a = &*sa.cast::<libc::sockaddr_in6>();
                    Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
                }
                _ => None,
            }
        }
    };
    let ones = |ip: IpAddr| match ip {
        IpAddr::V4(m) => u32::from(m).count_ones() as u8,
        IpAddr::V6(m) => u128::from(m).count_ones() as u8,
    };
    let mut out = Vec::new();
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is an element of the list.
        let a = unsafe { &*at };
        if let Some(addr) = ip(a.ifa_addr) {
            out.push(Address {
                // SAFETY: the name is a C string that lives as long as the list.
                iface: unsafe { CStr::from_ptr(a.ifa_name) }
                    .to_string_lossy()
                    .into_owned(),
                ip: addr,
                prefix: ip(a.ifa_netmask).map_or(if addr.is_ipv4() { 32 } else { 128 }, ones),
                point_to_point: a.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0,
            });
        }
        at = a.ifa_next;
    }
    // SAFETY: from getifaddrs above, freed once.
    unsafe { libc::freeifaddrs(list) };
    Ok(out)
}

/// Addresses assigned to an interface.
pub fn iface_addrs(iface: &str) -> Result<HashSet<IpAddr>> {
    Ok(addresses()?
        .into_iter()
        .filter(|a| a.iface == iface)
        .map(|a| a.ip)
        .collect())
}

fn index_of(iface: &str) -> Result<u16> {
    let name = std::ffi::CString::new(iface)?;
    // SAFETY: a plain lookup by name.
    let i = unsafe { libc::if_nametoindex(name.as_ptr()) };
    match u16::try_from(i) {
        Ok(i) if i != 0 => Ok(i),
        _ => bail!("no interface {iface}"),
    }
}

fn name_of(index: u16) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size the call asks for.
    let p = unsafe { libc::if_indextoname(u32::from(index), buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: on success the buffer holds a C string.
    Some(
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

// ------------------------------------------------------------------ routes --

/// The kernel's routing table.
fn dump() -> Result<Vec<Route>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    for _ in 0..5 {
        let mut len = 0usize;
        // SAFETY: asks for the size only.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            return Err(Error::last_os_error()).context("reading the routing table");
        }
        // Leave room for routes added in between.
        len += len / 8 + 4096;
        let mut buf = vec![0u8; len];
        // SAFETY: the buffer is `len` bytes long.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r == 0 {
            buf.truncate(len);
            return Ok(rtmsg::messages(&buf).filter_map(rtmsg::parse).collect());
        }
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e).context("reading the routing table");
        }
    }
    bail!("the routing table keeps growing")
}

/// A routing socket for changing routes.
struct Changer {
    fd: OwnedFd,
    seq: i32,
}

fn routing_socket() -> Result<OwnedFd> {
    // SAFETY: a new descriptor that we own from here on.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(Error::last_os_error()).context("opening a routing socket");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Changer {
    fn new() -> Result<Changer> {
        let fd = routing_socket()?;
        // We don't read replies; errors come back from the write.
        // SAFETY: plain shutdown on our own socket.
        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RD) };
        Ok(Changer { fd, seq: 0 })
    }

    fn send(&mut self, kind: u8, dest: &Dest, hop: &Hop) -> std::io::Result<()> {
        self.seq += 1;
        let m = rtmsg::request(kind, self.seq, dest, hop);
        // SAFETY: the buffer is valid for its length.
        let n = unsafe { libc::write(self.fd.as_raw_fd(), m.as_ptr().cast(), m.len()) };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    /// Add a route; one that's already there is fine.
    fn add(&mut self, dest: &Dest, hop: &Hop) -> std::io::Result<()> {
        match self.send(RTM_ADD, dest, hop) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            r => r,
        }
    }

    fn delete(&mut self, route: &Route) {
        if let Err(e) = self.send(RTM_DELETE, &route.dest, &route.hop) {
            // Gone already, with its network.
            debug!("deleting {:?}: {e}", route.dest);
        }
    }
}

/// The physical way out for a family: the system's default route, unless
/// that's the tunnel's; then the one of another interface, or the way to the
/// VPN server.
fn physical(routes: &[Route], v4: bool, tunnel: u16, server: Option<IpAddr>) -> Option<Hop> {
    let usable = |r: &&Route| !r.ours && r.hop.index != tunnel && r.dest.addr.is_ipv4() == v4;
    let default = |scoped: bool| {
        routes
            .iter()
            .filter(usable)
            .filter(|r| r.dest.prefix == 0 && r.dest.scoped == scoped)
            // The system gives its own tunnels scoped default routes.
            .find(|r| !scoped || name_of(r.hop.index).is_some_and(|n| !n.starts_with("utun")))
    };
    default(false)
        .or_else(|| default(true))
        .or_else(|| {
            let to = Dest::host(server?);
            routes.iter().filter(usable).find(|r| r.dest == to)
        })
        .map(|r| r.hop.clone())
}

/// The interface that leads to the internet without the VPN.
pub fn physical_iface(tunnel: &str) -> Option<String> {
    let tunnel = index_of(tunnel).unwrap_or(0);
    name_of(physical(&dump().ok()?, true, tunnel, None)?.index)
}

/// The routes split tunneling needs, given the ones that are there.
fn wanted(
    split: &[Dest],
    mode: SplitMode,
    routes: &[Route],
    hops: [Option<&Hop>; 2],
    tunnel: u16,
    addresses: &[Address],
    tunnel_name: &str,
) -> BTreeMap<Dest, Hop> {
    let own: Vec<IpAddr> = addresses
        .iter()
        .filter(|a| a.iface == tunnel_name)
        .map(|a| a.ip)
        .collect();
    // Neighbors on the LAN need no route, and a router might not send our
    // packets back to them.
    let on_link: Vec<Dest> = addresses
        .iter()
        .filter(|a| a.iface != tunnel_name)
        .map(|a| Dest::net(a.ip, a.prefix))
        .collect();
    // Whether the tunnel carries IPv4 or IPv6 at all.
    let carries = |v4: bool| {
        own.iter().any(|ip| match ip {
            IpAddr::V4(_) => v4,
            IpAddr::V6(a) => !v4 && !a.is_unicast_link_local(),
        })
    };
    let hop = |d: &Dest| {
        let v4 = d.addr.is_ipv4();
        // Nothing to route into a tunnel that can't take it: the packet
        // filter refuses it instead.
        hops[usize::from(!v4)].filter(|_| mode == SplitMode::Exclude || carries(v4))
    };
    let skip =
        |d: &Dest| d.prefix == 0 || d.addr.is_loopback() || on_link.iter().any(|l| l.covers(d));
    let mut out = BTreeMap::new();
    for d in split.iter().filter(|d| !skip(d)) {
        if let Some(h) = hop(d) {
            out.insert(*d, h.clone());
        }
    }
    if mode == SplitMode::Exclude {
        // The server may push routes at least as specific as a listed
        // network. Two routes for its halves win over those.
        let pushed = routes.iter().filter(|r| {
            r.hop.index == tunnel
                && !r.ours
                && !r.dest.scoped
                && !own.iter().any(|ip| r.dest.covers(&Dest::host(*ip)))
        });
        for r in pushed {
            if split.iter().any(|d| d.covers(&r.dest))
                && let (Some(halves), Some(h)) = (r.dest.halves(), hop(&r.dest))
            {
                out.extend(halves.map(|half| (half, h.clone())));
            }
        }
    }
    // Lets the daemon's sockets use the tunnel for any destination.
    for v4 in [true, false] {
        if carries(v4) {
            let any = if v4 {
                IpAddr::from([0; 4])
            } else {
                IpAddr::from([0; 16])
            };
            out.insert(
                Dest {
                    addr: any,
                    prefix: 0,
                    scoped: true,
                },
                Hop {
                    gateway: Gateway::Link,
                    index: tunnel,
                },
            );
        }
    }
    out
}

/// Bring the routes in line with the rules and the network as it is now.
fn sync(st: &mut State) -> Result<Direct> {
    let now = Instant::now();
    st.dynamic.retain(|_, until| *until > now);
    let routes = dump()?;
    let hop4 = physical(&routes, true, st.tunnel, st.spec.server);
    let hop6 = physical(&routes, false, st.tunnel, st.spec.server);
    let direct = Direct {
        v4: hop4.is_some(),
        v6: hop6.is_some(),
    };
    // The VPN's own default routes are `0/1` and `128/1`, or `2000::/3`.
    let carries = |v4: bool| {
        routes.iter().any(|r| {
            r.hop.index == st.tunnel
                && !r.ours
                && !r.dest.scoped
                && r.dest.prefix <= 3
                && r.dest.addr.is_ipv4() == v4
        })
    };
    if let Ok(mut s) = SIDES.write() {
        *s = Sides {
            tunnel: Some(st.tunnel),
            direct_v4: hop4.as_ref().map(|h| h.index),
            direct_v6: hop6.as_ref().map(|h| h.index),
            default_v4: carries(true),
            default_v6: carries(false),
        };
    }
    let into_tunnel = Hop {
        gateway: Gateway::Link,
        index: st.tunnel,
    };
    let hops = match st.spec.mode {
        SplitMode::Exclude => [hop4.as_ref(), hop6.as_ref()],
        SplitMode::Include => [Some(&into_tunnel); 2],
    };
    let split: Vec<Dest> = st
        .listed
        .iter()
        .copied()
        .chain(st.dynamic.keys().map(|ip| Dest::host(*ip)))
        .collect();
    let addresses = addresses()?;
    let mut want = wanted(
        &split,
        st.spec.mode,
        &routes,
        hops,
        st.tunnel,
        &addresses,
        &st.spec.iface,
    );
    let own = match st.spec.mode {
        SplitMode::Exclude => own_routes(&addresses, &st.spec.iface, index_of("lo0")?),
        SplitMode::Include => BTreeMap::new(),
    };

    let mut change = Changer::new()?;
    for r in &routes {
        if !r.ours && r.hop.index == st.tunnel && own.contains_key(&r.dest) {
            change.delete(r);
        }
    }
    want.extend(own);
    let mut have = HashSet::new();
    let mut removed = 0;
    for r in routes.iter().filter(|r| r.ours) {
        if want.get(&r.dest) == Some(&r.hop) {
            have.insert(r.dest);
        } else {
            change.delete(r);
            removed += 1;
        }
    }
    let (mut added, mut failed) = (0, None);
    for (dest, hop) in want.iter().filter(|(d, _)| !have.contains(d)) {
        match change.add(dest, hop) {
            Ok(()) => added += 1,
            Err(e) => failed = Some((*dest, e)),
        }
    }
    if let Some((dest, e)) = failed {
        warn!("split route to {}/{}: {e}", dest.addr, dest.prefix);
    }
    if added + removed > 0 {
        info!("split: {added} route(s) added, {removed} removed");
    }
    Ok(direct)
}

/// macOS sends packets for the tunnel's own IPv4 address into the tunnel.
/// Among them are the packet filter's refusals of excluded traffic, so the
/// server would see the excluded address, and the app would wait for an
/// answer that never comes. With this route they stay here.
fn own_routes(addresses: &[Address], tunnel_name: &str, loopback: u16) -> BTreeMap<Dest, Hop> {
    addresses
        .iter()
        .filter(|a| a.iface == tunnel_name && a.ip.is_ipv4())
        .map(|a| {
            let hop = Hop {
                gateway: Gateway::Router(IpAddr::from([127, 0, 0, 1])),
                index: loopback,
            };
            (Dest::host(a.ip), hop)
        })
        .collect()
}

// ------------------------------------------------------------- the network --

fn dests(nets: &[String]) -> impl Iterator<Item = Dest> {
    nets.iter().filter_map(|n| match Rule::parse(n) {
        Ok(Rule::Net { addr, prefix }) => Some(Dest::net(addr, prefix)),
        _ => None,
    })
}

/// The packet filter's view of the rules.
fn load_filter(st: &State) -> Result<()> {
    let of = |v4: bool, listed: &[String]| {
        let ips = st.dynamic.keys().filter(|ip| ip.is_ipv4() == v4);
        listed
            .iter()
            .cloned()
            .chain(ips.map(ToString::to_string))
            .collect()
    };
    pf::load_split(Some(pf::Split {
        mode: st.spec.mode,
        iface: st.spec.iface.clone(),
        tunnel: iface_addrs(&st.spec.iface)?.into_iter().collect(),
        capture_dns: st.spec.capture_dns,
        v4: of(true, &st.spec.static_v4),
        v6: of(false, &st.spec.static_v6),
    }))
}

/// Set everything up for a fresh connection. On failure, call [`stop`] to
/// clean up what was already done.
pub fn start(spec: &Spec) -> Result<Direct> {
    let mut guard = state();
    let st = guard.insert(State {
        tunnel: index_of(&spec.iface)?,
        listed: dests(&spec.static_v4)
            .chain(dests(&spec.static_v6))
            .collect(),
        dynamic: HashMap::new(),
        spec: spec.clone(),
    });
    // The filter first: until the routes are there, it refuses.
    load_filter(st)?;
    let direct = sync(st)?;
    if spec.mode == SplitMode::Exclude && !direct.v4 {
        bail!("couldn't find the physical network's gateway");
    }
    Ok(direct)
}

/// Remove our routes and rules.
pub fn stop() -> Result<()> {
    *state() = None;
    if let Ok(mut s) = SIDES.write() {
        *s = Sides::default();
    }
    let routes = remove_routes();
    pf::load_split(None).and(routes)
}

pub fn remove_routes() -> Result<()> {
    let mut change = Changer::new()?;
    for r in dump()?.iter().filter(|r| r.ours) {
        change.delete(r);
    }
    Ok(())
}

fn with_state(f: impl FnOnce(&mut State) -> Result<()>) -> Result<()> {
    match state().as_mut() {
        Some(st) => f(st),
        None => Ok(()),
    }
}

/// Replace the listed networks while connected.
pub fn set_static(v4: &[String], v6: &[String]) -> Result<()> {
    with_state(|st| {
        st.listed = dests(v4).chain(dests(v6)).collect();
        st.spec.static_v4 = v4.to_vec();
        st.spec.static_v6 = v6.to_vec();
        load_filter(st)?;
        sync(st).map(|_| ())
    })
}

/// Split these addresses for so many seconds.
pub fn add_dynamic(entries: &[(IpAddr, u32)]) -> Result<()> {
    with_state(|st| {
        let now = Instant::now();
        let mut new = Vec::new();
        for (ip, secs) in entries {
            let until = now + Duration::from_secs(u64::from(*secs));
            match st.dynamic.get_mut(ip) {
                Some(have) => *have = (*have).max(until),
                None => {
                    st.dynamic.insert(*ip, until);
                    new.push(*ip);
                }
            }
        }
        if new.is_empty() {
            return Ok(());
        }
        let of = |v4: bool| -> Vec<String> {
            new.iter()
                .filter(|ip| ip.is_ipv4() == v4)
                .map(ToString::to_string)
                .collect()
        };
        pf::add_split(&of(true), &of(false))?;
        sync(st).map(|_| ())
    })
}

/// Stop splitting addresses learned for domains that are no longer listed.
pub fn forget_dynamic(ips: &[IpAddr]) {
    let r = with_state(|st| {
        for ip in ips {
            st.dynamic.remove(ip);
        }
        load_filter(st)?;
        sync(st).map(|_| ())
    });
    if let Err(e) = r {
        warn!("removing split addresses: {e:#}");
    }
}

/// Nothing to tell: without IPv6 there's no route, and the filter refuses
/// what would enter the tunnel instead.
pub fn set_direct_v6(_available: bool) -> Result<()> {
    Ok(())
}

/// Follow a change of the physical network.
pub fn sync_direct(_tunnel: &str, _server: Option<IpAddr>) -> Result<Direct> {
    match state().as_mut() {
        Some(st) => sync(st),
        None => bail!("split tunneling is off"),
    }
}

/// Unlike on Linux, only 127.0.0.1 itself works until others are added.
pub fn claim_loopback(ip: IpAddr) -> Result<()> {
    if iface_addrs("lo0")?.contains(&ip) {
        return Ok(());
    }
    let out = std::process::Command::new("/sbin/ifconfig")
        .args(["lo0", "alias", &format!("{ip}/32")])
        .output()
        .context("running ifconfig")?;
    if !out.status.success() {
        bail!("ifconfig: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Call `changed` whenever the network changes, once per burst.
pub fn watch(changed: impl Fn() + Send + Sync + 'static) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = watch_once(&changed).await {
                debug!("watching routes: {e:#}");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
}

async fn watch_once(changed: &(impl Fn() + Send + Sync)) -> Result<()> {
    let fd = routing_socket()?;
    // SAFETY: fcntl on our own socket.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(Error::last_os_error().into());
    }
    // SAFETY: the descriptor is owned by the `AsyncFd` and stays open with it.
    let fd = unsafe { AsyncFd::register(fd) }?;
    let mut buf = vec![0u8; 4096];
    // Catch what changed before we were listening.
    tokio::time::sleep(SETTLE).await;
    changed();
    loop {
        if let Ok(r) = tokio::time::timeout(RECHECK, next_change(&fd, &mut buf)).await {
            r?;
        }
        let until = tokio::time::Instant::now() + SETTLE;
        while let Ok(r) = tokio::time::timeout_at(until, next_change(&fd, &mut buf)).await {
            r?;
        }
        changed();
    }
}

/// Wait for a notification about the network.
async fn next_change(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> std::io::Result<()> {
    loop {
        let mut ready = fd.readable().await?;
        let read = ready.try_io(|fd| {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            usize::try_from(n).map_err(|_| Error::last_os_error())
        });
        match read {
            Ok(Ok(0)) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(Ok(n)) if rtmsg::messages(&buf[..n]).any(rtmsg::is_network_change) => {
                return Ok(());
            }
            // Too much happened to report it all.
            Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            _ => {}
        }
    }
}

/// Addresses that aren't out on the internet; the VPN's own resolvers are
/// often among them, and their routes are right as they are.
fn is_local(ip: IpAddr) -> bool {
    crate::gateway::is_local(ip)
}

/// Send a socket's traffic out on `side`, whatever the split routes say
/// about its destination.
pub fn prepare_socket(socket: &socket2::Socket, target: IpAddr, side: Side) -> Result<()> {
    let sides = SIDES.read().map(|s| *s).unwrap_or_default();
    let v4 = target.is_ipv4();
    let index = match side {
        Side::Default => {
            let carried = if v4 {
                sides.default_v4
            } else {
                sides.default_v6
            };
            if !carried || is_local(target) {
                return Ok(());
            }
            sides.tunnel
        }
        Side::Tunnel => sides.tunnel,
        Side::Direct if v4 => sides.direct_v4,
        Side::Direct => sides.direct_v6,
    };
    let index = index
        .and_then(|i| NonZeroU32::new(u32::from(i)))
        .context("that side has no network")?;
    if v4 {
        socket.bind_device_by_index_v4(Some(index))?;
    } else {
        socket.bind_device_by_index_v6(Some(index))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Dest {
        dests(&[s.to_string()]).next().unwrap()
    }

    fn router(ip: &str, index: u16) -> Hop {
        Hop {
            gateway: Gateway::Router(ip.parse().unwrap()),
            index,
        }
    }

    fn route(dest: &str, hop: Hop) -> Route {
        Route {
            dest: net(dest),
            hop,
            ours: false,
        }
    }

    fn address(iface: &str, ip: &str, prefix: u8) -> Address {
        Address {
            iface: iface.into(),
            ip: ip.parse().unwrap(),
            prefix,
            point_to_point: false,
        }
    }

    #[test]
    fn plans_routes_around_the_tunnel() {
        let (gw, vpn) = (router("192.168.1.1", 4), router("10.8.0.1", 20));
        let routes = [
            route("0.0.0.0/0", gw.clone()),
            route("0.0.0.0/1", vpn.clone()),
            route("10.8.0.0/24", vpn.clone()),
            route("5.6.0.0/16", vpn.clone()),
            route("9.9.0.0/16", vpn.clone()),
        ];
        assert_eq!(physical(&routes, true, 20, None), Some(gw.clone()));
        assert_eq!(physical(&routes, false, 20, None), None);
        let split = [
            net("5.0.0.0/8"),
            net("10.0.0.0/8"),
            net("1.2.3.4"),
            net("192.168.1.7"),
            net("2a01::/16"),
        ];
        let addrs = [
            address("en0", "192.168.1.50", 24),
            address("utun147", "10.8.0.6", 32),
        ];
        let hops = [Some(&gw), None];
        let got = wanted(
            &split,
            SplitMode::Exclude,
            &routes,
            hops,
            20,
            &addrs,
            "utun147",
        );
        let mut want: BTreeMap<Dest, Hop> = [
            "5.0.0.0/8",
            "10.0.0.0/8",
            "1.2.3.4",
            // Beats the pushed 5.6.0.0/16.
            "5.6.0.0/17",
            "5.6.128.0/17",
        ]
        .iter()
        .map(|d| (net(d), gw.clone()))
        .collect();
        want.insert(
            Dest {
                scoped: true,
                ..net("0.0.0.0/0")
            },
            Hop {
                gateway: Gateway::Link,
                index: 20,
            },
        );
        assert_eq!(got, want);

        let tunnel = Hop {
            gateway: Gateway::Link,
            index: 20,
        };
        let hops = [Some(&tunnel); 2];
        let mode = SplitMode::Include;
        let got = wanted(&split, mode, &routes, hops, 20, &addrs, "utun147");
        assert!(got.contains_key(&net("1.2.3.4")));
        assert!(!got.contains_key(&net("2a01::/16")), "it has no IPv6");
    }

    #[test]
    fn refusals_stay_on_this_machine() {
        let addrs = [
            address("en0", "192.168.1.50", 24),
            address("utun147", "10.8.0.6", 32),
            address("utun147", "fd00::6", 64),
        ];
        let got = own_routes(&addrs, "utun147", 1);
        assert_eq!(
            got,
            BTreeMap::from([(net("10.8.0.6"), router("127.0.0.1", 1))])
        );
    }

    /// The real table, without changing it.
    #[test]
    fn reads_the_routing_table() {
        let routes = dump().unwrap();
        assert!(routes.iter().any(|r| r.dest.covers(&net("127.0.0.1"))));
        let main = physical_iface("utun147").expect("this machine is online");
        assert!(addresses().unwrap().iter().any(|a| a.iface == main));
    }
}
