//! Windows side of split tunneling, much like macOS's: split destinations
//! get routes of their own, through the physical gateway in exclude mode,
//! into the tunnel in include mode. Being more specific than the VPN's `/1`
//! routes, they win, and apps get the right source address from the start.
//!
//! Routes alone could let split traffic slip: they vanish with the network
//! they belong to. So the filtering platform refuses split destinations on
//! the wrong side (`firewall::wfp`), and `watch` reports network changes for
//! `sync_direct` to put the routes back.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::AsRawSocket;
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portal_core::SplitMode;
use portal_core::names::{TAP_IFACE, TUNNEL_IFACE};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
};

use super::{Direct, Side, Spec};
use crate::firewall::wfp;
use crate::windows::iphlp::{self, Address, Hop, Route};

/// Wait for a burst of changes to settle.
const SETTLE: Duration = Duration::from_millis(500);
/// Look at the network this often even if nothing was reported.
const RECHECK: Duration = Duration::from_secs(20);

type Net = (IpAddr, u8);

struct State {
    spec: Spec,
    tunnel: u64,
    /// Listed networks.
    listed: Vec<Net>,
    /// Looked-up addresses, and until when they're split.
    dynamic: HashMap<IpAddr, Instant>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<State>> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Adapters for the daemon's own sockets, by index.
#[derive(Debug, Clone, Copy, Default)]
struct Sides {
    tunnel: Option<u32>,
    direct_v4: Option<u32>,
    direct_v6: Option<u32>,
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

// ---------------------------------------------------------------- adapters --

/// Both of our adapters; a connection uses one of them.
pub fn tunnel_luids() -> Vec<u64> {
    [TUNNEL_IFACE, TAP_IFACE]
        .into_iter()
        .filter_map(iphlp::luid_of)
        .collect()
}

/// The adapter in use.
pub fn tunnel() -> Option<u64> {
    tunnel_luids().into_iter().find(|l| iphlp::is_up(*l))
}

/// Addresses of the tunnel, whichever of the adapters it uses.
pub fn iface_addrs(_iface: &str) -> Result<HashSet<IpAddr>> {
    let Some(tunnel) = tunnel() else {
        return Ok(HashSet::new());
    };
    Ok(iphlp::addresses()?
        .into_iter()
        .filter(|a| a.luid == tunnel)
        .map(|a| a.ip)
        .collect())
}

/// The adapter that leads to the internet without the VPN.
pub fn physical_adapter() -> Option<u64> {
    let routes = iphlp::routes().ok()?;
    let not = tunnel_luids();
    let find = |v4| iphlp::default_routes(&routes, v4, &not).first().copied();
    find(true).or_else(|| find(false)).map(|h| h.luid)
}

// ------------------------------------------------------------------ routes --

fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => Ipv4Addr::from(wfp::mask_v4(a, len).0).into(),
        IpAddr::V6(a) => Ipv6Addr::from(wfp::mask_v6(a, len)).into(),
    }
}

fn host(ip: IpAddr) -> Net {
    (ip, if ip.is_ipv4() { 32 } else { 128 })
}

fn covers(net: &Net, other: &Net) -> bool {
    net.0.is_ipv4() == other.0.is_ipv4()
        && net.1 <= other.1
        && mask(net.0, net.1) == mask(other.0, net.1)
}

/// The two networks that make up `net`.
fn halves(net: &Net) -> Option<[Net; 2]> {
    let len = net.1 + 1;
    let upper = match net.0 {
        IpAddr::V4(a) if len <= 32 => {
            Ipv4Addr::from(u32::from(a) | 1u32.checked_shl(32 - u32::from(len))?).into()
        }
        IpAddr::V6(a) if len <= 128 => {
            Ipv6Addr::from(u128::from(a) | 1u128.checked_shl(128 - u32::from(len))?).into()
        }
        _ => return None,
    };
    Some([(net.0, len), (upper, len)])
}

fn any(v4: bool) -> Net {
    if v4 {
        (Ipv4Addr::UNSPECIFIED.into(), 0)
    } else {
        (Ipv6Addr::UNSPECIFIED.into(), 0)
    }
}

/// The physical way out for a family: the best default route that isn't the
/// tunnel's, or else the way to the VPN server.
fn physical(routes: &[Route], v4: bool, server: Option<IpAddr>, tunnels: &[u64]) -> Option<Hop> {
    let default = iphlp::default_routes(routes, v4, tunnels).first().copied();
    default.or_else(|| {
        let to = host(server.filter(|ip| ip.is_ipv4() == v4)?);
        routes
            .iter()
            .find(|r| r.dest == to && !r.ours && !tunnels.contains(&r.hop.luid))
            .map(|r| r.hop)
    })
}

/// The next hop for traffic into the tunnel. The DCO driver takes anything;
/// the TAP driver plays an Ethernet, whose router is any other address of
/// the tunnel's network.
fn into_tunnel(own: &[&Address], v4: bool, tunnel: u64, tap: bool) -> Option<Hop> {
    let next = if v4 {
        let a = own.iter().find(|a| a.ip.is_ipv4())?;
        let IpAddr::V4(ip) = a.ip else { return None };
        let (net, _) = wfp::mask_v4(ip, a.prefix);
        match (tap, a.prefix) {
            (true, 0..=30) => {
                let first = Ipv4Addr::from(net + 1);
                let second = Ipv4Addr::from(net + 2);
                if ip == first { second } else { first }.into()
            }
            _ => Ipv4Addr::UNSPECIFIED.into(),
        }
    } else {
        own.iter()
            .find(|a| matches!(a.ip, IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) != 0xfe80))?;
        if tap {
            // The address the TAP driver answers for.
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 8).into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        }
    };
    Some(Hop { luid: tunnel, next })
}

/// The routes split tunneling needs, given the ones that are there. `direct`
/// says which families the physical network carries.
fn wanted(
    split: &[Net],
    mode: SplitMode,
    routes: &[Route],
    hops: [Option<Hop>; 2],
    direct: Direct,
    tunnel: u64,
    addresses: &[Address],
) -> BTreeMap<Net, Hop> {
    let hop = |d: &Net| hops[usize::from(d.0.is_ipv6())];
    // Neighbors on the LAN need no route, and a router might not send our
    // packets back to them.
    let on_link: Vec<Net> = addresses
        .iter()
        .filter(|a| a.luid != tunnel)
        .map(|a| (a.ip, a.prefix))
        .collect();
    let skip = |d: &Net| d.1 == 0 || d.0.is_loopback() || on_link.iter().any(|l| covers(l, d));
    let mut out = BTreeMap::new();
    for d in split.iter().filter(|d| !skip(d)) {
        if let Some(h) = hop(d) {
            out.insert(*d, h);
        }
    }
    match mode {
        SplitMode::Exclude => {
            // The server may push routes at least as specific as a listed
            // network. Two routes for its halves win over those.
            let own: Vec<Net> = addresses
                .iter()
                .filter(|a| a.luid == tunnel)
                .map(|a| host(a.ip))
                .collect();
            let pushed = routes.iter().filter(|r| {
                r.hop.luid == tunnel && !r.ours && !own.iter().any(|ip| covers(&r.dest, ip))
            });
            for r in pushed {
                if split.iter().any(|d| covers(d, &r.dest))
                    && let (Some(halves), Some(h)) = (halves(&r.dest), hop(&r.dest))
                {
                    out.extend(halves.map(|half| (half, h)));
                }
            }
        }
        SplitMode::Include => {
            // Lets the daemon's sockets use the tunnel for any destination.
            // Its high metric keeps everyone else on the physical network, so
            // there has to be one: on a network without IPv6 this would
            // take all of that into the tunnel.
            for (v4, direct) in [(true, direct.v4), (false, direct.v6)] {
                if let Some(h) = hops[usize::from(!v4)].filter(|_| direct) {
                    out.insert(any(v4), h);
                }
            }
        }
    }
    out
}

/// Bring the routes in line with the rules and the network as it is now.
fn sync(st: &mut State) -> Result<Direct> {
    let now = Instant::now();
    st.dynamic.retain(|_, until| *until > now);
    let routes = iphlp::routes()?;
    let addresses = iphlp::addresses()?;
    let tunnels = tunnel_luids();
    let hop4 = physical(&routes, true, st.spec.server, &tunnels);
    let hop6 = physical(&routes, false, st.spec.server, &tunnels);
    let direct = Direct {
        v4: hop4.is_some(),
        v6: hop6.is_some(),
    };
    // The VPN's own default routes are `0/1` and `128/1`, or `2000::/3`.
    let carries = |v4: bool| {
        routes.iter().any(|r| {
            r.hop.luid == st.tunnel && !r.ours && r.dest.1 <= 3 && r.dest.0.is_ipv4() == v4
        })
    };
    if let Ok(mut s) = SIDES.write() {
        *s = Sides {
            tunnel: iphlp::index_of(st.tunnel),
            direct_v4: hop4.and_then(|h| iphlp::index_of(h.luid)),
            direct_v6: hop6.and_then(|h| iphlp::index_of(h.luid)),
            default_v4: carries(true),
            default_v6: carries(false),
        };
    }
    let own: Vec<&Address> = addresses.iter().filter(|a| a.luid == st.tunnel).collect();
    let tap = iphlp::luid_of(TAP_IFACE) == Some(st.tunnel);
    let hops = match st.spec.mode {
        SplitMode::Exclude => [hop4, hop6],
        SplitMode::Include => [true, false].map(|v4| into_tunnel(&own, v4, st.tunnel, tap)),
    };
    let split: Vec<Net> = st
        .listed
        .iter()
        .copied()
        .chain(st.dynamic.keys().map(|ip| host(*ip)))
        .collect();
    let want = wanted(
        &split,
        st.spec.mode,
        &routes,
        hops,
        direct,
        st.tunnel,
        &addresses,
    );

    let mut have = HashSet::new();
    let (mut added, mut removed, mut failed) = (0, 0, None);
    for r in routes.iter().filter(|r| r.ours) {
        if want.get(&r.dest) == Some(&r.hop) {
            have.insert(r.dest);
        } else {
            if let Err(e) = iphlp::delete_route(r.dest, r.hop) {
                debug!("deleting {:?}: {e:#}", r.dest);
            }
            removed += 1;
        }
    }
    for (dest, hop) in want.iter().filter(|(d, _)| !have.contains(d)) {
        match iphlp::add_route(*dest, *hop) {
            Ok(()) => added += 1,
            Err(e) => failed = Some((*dest, e)),
        }
    }
    if let Some((dest, e)) = failed {
        warn!("split route to {}/{}: {e:#}", dest.0, dest.1);
    }
    if added + removed > 0 {
        info!("split: {added} route(s) added, {removed} removed");
    }
    Ok(direct)
}

// ------------------------------------------------------------- the network --

fn nets(list: &[String]) -> impl Iterator<Item = Net> {
    list.iter()
        .filter_map(|n| wfp::parse_net(n))
        .map(|(ip, len)| (mask(ip, len), len))
}

/// The filtering platform's view of the rules.
fn load_filter(st: &State) -> Result<()> {
    wfp::load_split(Some(wfp::Split {
        mode: st.spec.mode,
        capture_dns: st.spec.capture_dns.is_some(),
        nets: st.listed.iter().copied().collect(),
        hosts: st.dynamic.keys().copied().collect(),
        apps: crate::split::apps::paths(),
    }))
}

/// Set everything up for a fresh connection. On failure, call [`stop`] to
/// clean up what was already done.
pub fn start(spec: &Spec) -> Result<Direct> {
    let mut guard = state();
    let st = guard.insert(State {
        tunnel: tunnel().context("the tunnel's adapter isn't up")?,
        listed: nets(&spec.static_v4).chain(nets(&spec.static_v6)).collect(),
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
    wfp::load_split(None).and(routes)
}

pub fn remove_routes() -> Result<()> {
    for r in iphlp::routes()?.iter().filter(|r| r.ours) {
        if let Err(e) = iphlp::delete_route(r.dest, r.hop) {
            debug!("deleting {:?}: {e:#}", r.dest);
        }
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
        st.listed = nets(v4).chain(nets(v6)).collect();
        load_filter(st)?;
        sync(st).map(|_| ())
    })
}

/// Split these addresses for so many seconds.
pub fn add_dynamic(entries: &[(IpAddr, u32)]) -> Result<()> {
    with_state(|st| {
        let now = Instant::now();
        let mut new = false;
        for (ip, secs) in entries {
            let until = now + Duration::from_secs(u64::from(*secs));
            match st.dynamic.get_mut(ip) {
                Some(have) => *have = (*have).max(until),
                None => {
                    st.dynamic.insert(*ip, until);
                    new = true;
                }
            }
        }
        if !new {
            return Ok(());
        }
        load_filter(st)?;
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
    let direct = match state().as_mut() {
        Some(st) => sync(st)?,
        None => bail!("split tunneling is off"),
    };
    // App rules name the adapter, which may be another one now.
    crate::split::apps::refresh();
    Ok(direct)
}

/// The ways out of the computer: the tunnel's and the physical ones.
pub fn hops() -> Option<(SplitMode, [Option<Hop>; 2])> {
    let guard = state();
    let st = guard.as_ref()?;
    let hops = match st.spec.mode {
        SplitMode::Exclude => {
            let routes = iphlp::routes().ok()?;
            let tunnels = tunnel_luids();
            [true, false].map(|v4| physical(&routes, v4, st.spec.server, &tunnels))
        }
        SplitMode::Include => {
            let addresses = iphlp::addresses().ok()?;
            let own: Vec<&Address> = addresses.iter().filter(|a| a.luid == st.tunnel).collect();
            let tap = iphlp::luid_of(TAP_IFACE) == Some(st.tunnel);
            [true, false].map(|v4| into_tunnel(&own, v4, st.tunnel, tap))
        }
    };
    Some((st.spec.mode, hops))
}

/// Every address in 127.0.0.0/8 works without asking.
pub fn claim_loopback(_ip: IpAddr) -> Result<()> {
    Ok(())
}

/// The network apart from what split tunneling did to it.
fn snapshot() -> Option<(HashSet<Route>, HashSet<Address>)> {
    let routes = iphlp::routes().ok()?;
    let routes = routes.into_iter().filter(|r| !r.ours).collect();
    Some((routes, iphlp::addresses().ok()?.into_iter().collect()))
}

/// Call `changed` whenever the network changes, once per burst.
pub fn watch(changed: impl Fn() + Send + Sync + 'static) -> JoinHandle<()> {
    tokio::spawn(async move {
        let watch = match iphlp::Watch::new() {
            Ok(w) => Some(w),
            Err(e) => {
                warn!("watching the network: {e:#}");
                None
            }
        };
        // Catch what changed before we were listening.
        tokio::time::sleep(SETTLE).await;
        let mut known = snapshot();
        changed();
        loop {
            let reported = match &watch {
                Some(w) => tokio::time::timeout(RECHECK, w.changed()).await.is_ok(),
                None => {
                    tokio::time::sleep(RECHECK).await;
                    false
                }
            };
            if reported {
                tokio::time::sleep(SETTLE).await;
            }
            let now = snapshot();
            // Our own routes are reported too.
            if !reported || now != known {
                known = now;
                changed();
            }
        }
    })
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
            // The VPN's own resolvers are often local addresses, and their
            // routes are right as they are.
            if !carried || crate::gateway::is_local(target) {
                return Ok(());
            }
            sides.tunnel
        }
        Side::Tunnel => sides.tunnel,
        Side::Direct if v4 => sides.direct_v4,
        Side::Direct => sides.direct_v6,
    };
    let index = index.context("that side has no network")?;
    // For IPv4 the index goes in network byte order.
    let (level, option, value) = if v4 {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    // SAFETY: the option takes a 32-bit number, which outlives the call.
    let r = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            (&raw const value).cast(),
            4,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error()).context("choosing the network adapter");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUN: u64 = 20;
    const NIC: u64 = 4;

    fn net(s: &str) -> Net {
        nets(&[s.to_string()]).next().unwrap()
    }

    fn hop(next: &str, luid: u64) -> Hop {
        Hop {
            luid,
            next: next.parse().unwrap(),
        }
    }

    fn route(dest: &str, hop: Hop) -> Route {
        Route {
            dest: net(dest),
            hop,
            metric: 1,
            manual: true,
            ours: false,
        }
    }

    fn address(luid: u64, ip: &str, prefix: u8) -> Address {
        Address {
            luid,
            ip: ip.parse().unwrap(),
            prefix,
        }
    }

    #[test]
    fn plans_routes_around_the_tunnel() {
        let (gw, vpn) = (hop("192.168.1.1", NIC), hop("10.8.0.1", TUN));
        let routes = [
            route("0.0.0.0/1", vpn),
            route("10.8.0.0/24", vpn),
            route("5.6.0.0/16", vpn),
            route("9.9.0.0/16", vpn),
        ];
        let split = [
            net("5.0.0.0/8"),
            net("10.0.0.0/8"),
            net("1.2.3.4"),
            net("192.168.1.7"),
            net("2a01::/16"),
        ];
        let addrs = [
            address(NIC, "192.168.1.50", 24),
            address(TUN, "10.8.0.6", 24),
        ];
        let got = wanted(
            &split,
            SplitMode::Exclude,
            &routes,
            [Some(gw), None],
            Direct {
                v4: true,
                v6: false,
            },
            TUN,
            &addrs,
        );
        let want: BTreeMap<Net, Hop> = [
            "5.0.0.0/8",
            "10.0.0.0/8",
            "1.2.3.4",
            // Beats the pushed 5.6.0.0/16.
            "5.6.0.0/17",
            "5.6.128.0/17",
        ]
        .iter()
        .map(|d| (net(d), gw))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn finds_a_way_into_the_tunnel() {
        let v4 = address(TUN, "10.8.0.6", 24);
        let link = address(TUN, "fe80::1234", 64);
        let own = [&v4, &link];
        assert_eq!(
            into_tunnel(&own, true, TUN, true),
            Some(hop("10.8.0.1", TUN))
        );
        assert_eq!(
            into_tunnel(&own, true, TUN, false),
            Some(hop("0.0.0.0", TUN))
        );
        assert_eq!(into_tunnel(&own, false, TUN, false), None, "no IPv6");
        let first = address(TUN, "10.8.0.1", 30);
        assert_eq!(
            into_tunnel(&[&first], true, TUN, true),
            Some(hop("10.8.0.2", TUN))
        );

        let into = into_tunnel(&own, true, TUN, false);
        let addrs = [address(NIC, "192.168.1.50", 24), v4.clone()];
        let listed = |hops, v6| {
            let direct = Direct { v4: true, v6 };
            let split = [net("1.2.3.4"), net("2a01::/16")];
            let mode = SplitMode::Include;
            let got = wanted(&split, mode, &[], hops, direct, TUN, &addrs);
            got.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(
            listed([into, None], false),
            [net("0.0.0.0/0"), net("1.2.3.4")]
        );
        // Without IPv6 outside, the rest of it must not end up in the tunnel.
        let into6 = Some(hop("::", TUN));
        assert_eq!(
            listed([into, into6], false),
            [net("0.0.0.0/0"), net("1.2.3.4"), net("2a01::/16")]
        );
        assert!(listed([into, into6], true).contains(&net("::/0")));
    }

    #[test]
    fn splits_networks_in_halves() {
        assert_eq!(
            halves(&net("0.0.0.0/1")),
            Some([net("0.0.0.0/2"), net("64.0.0.0/2")])
        );
        assert_eq!(
            halves(&net("2000::/3")),
            Some([net("2000::/4"), net("3000::/4")])
        );
        assert_eq!(halves(&net("1.2.3.4")), None);
    }
}
