//! Messages of macOS's routing socket (`man 4 route`), which adds thousands
//! of routes in the time the `route` command takes for a few. The layout is
//! spelled out here rather than taken from C structs, so it's tested
//! everywhere.

use std::net::IpAddr;

pub const RTM_ADD: u8 = 1;
pub const RTM_DELETE: u8 = 2;
pub const RTM_CHANGE: u8 = 3;
pub const RTM_NEWADDR: u8 = 0xc;
pub const RTM_DELADDR: u8 = 0xd;
pub const RTM_IFINFO: u8 = 0xe;
const RTM_VERSION: u8 = 5;

const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_LLINFO: i32 = 0x400;
const RTF_STATIC: i32 = 0x800;
/// Free for applications; both together mark the routes we added, so they
/// can be found again even after a crash.
const OURS: i32 = 0x4000 | 0x8000;
const RTF_WASCLONED: i32 = 0x20000;
const RTF_IFSCOPE: i32 = 0x100_0000;

const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;

/// `struct rt_msghdr`.
const HEADER: usize = 92;

/// What a route leads to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Gateway {
    /// A router on the interface.
    Router(IpAddr),
    /// The interface itself.
    Link,
}

/// A way out: a gateway and the index of the interface it's on.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hop {
    pub gateway: Gateway,
    pub index: u16,
}

/// Where a route applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dest {
    pub addr: IpAddr,
    pub prefix: u8,
    /// Only for sockets bound to its interface.
    pub scoped: bool,
}

impl Dest {
    pub fn net(addr: IpAddr, prefix: u8) -> Dest {
        Dest {
            addr: portal_core::split::network(addr, prefix),
            prefix,
            scoped: false,
        }
    }

    pub fn host(addr: IpAddr) -> Dest {
        Dest::net(addr, max_prefix(addr))
    }

    fn is_host(&self) -> bool {
        self.prefix == max_prefix(self.addr)
    }

    /// `other` lies within this network.
    pub fn covers(&self, other: &Dest) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4()
            && self.prefix <= other.prefix
            && portal_core::split::network(other.addr, self.prefix) == self.addr
    }

    /// The two networks that make up this one, whose routes win over its.
    pub fn halves(&self) -> Option<[Dest; 2]> {
        if self.is_host() {
            return None;
        }
        let prefix = self.prefix + 1;
        let upper = match self.addr {
            IpAddr::V4(a) => IpAddr::from((u32::from(a) | 1 << (32 - prefix)).to_be_bytes()),
            IpAddr::V6(a) => IpAddr::from((u128::from(a) | 1 << (128 - prefix)).to_be_bytes()),
        };
        Some([self.addr, upper].map(|addr| Dest {
            addr,
            prefix,
            scoped: self.scoped,
        }))
    }
}

fn max_prefix(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

/// One route of the kernel's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub dest: Dest,
    pub hop: Hop,
    pub ours: bool,
}

/// Socket addresses are padded to four bytes; an empty one takes four.
fn padded(len: usize) -> usize {
    len.max(1).next_multiple_of(4)
}

fn sockaddr(addr: IpAddr, scope: u16) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => {
            let mut s = vec![0u8; 16];
            (s[0], s[1]) = (16, AF_INET);
            s[4..8].copy_from_slice(&a.octets());
            s
        }
        IpAddr::V6(a) => {
            let mut s = vec![0u8; 28];
            (s[0], s[1]) = (28, AF_INET6);
            s[8..24].copy_from_slice(&a.octets());
            if a.is_unicast_link_local() {
                // The kernel keeps the interface inside the address.
                s[10..12].copy_from_slice(&scope.to_be_bytes());
            }
            s
        }
    }
}

fn sockaddr_link(index: u16) -> Vec<u8> {
    let mut s = vec![0u8; 20];
    (s[0], s[1]) = (20, AF_LINK);
    s[2..4].copy_from_slice(&index.to_ne_bytes());
    s
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    let all = match addr {
        IpAddr::V4(_) => IpAddr::from([0xff; 4]),
        IpAddr::V6(_) => IpAddr::from([0xff; 16]),
    };
    portal_core::split::network(all, prefix)
}

/// A request to add or delete one of our routes.
pub fn request(kind: u8, seq: i32, dest: &Dest, hop: &Hop) -> Vec<u8> {
    let mut flags = RTF_UP | RTF_STATIC | OURS;
    let mut addrs = RTA_DST | RTA_GATEWAY | RTA_IFP;
    let mut parts = vec![sockaddr(dest.addr, hop.index)];
    match &hop.gateway {
        Gateway::Router(ip) => {
            flags |= RTF_GATEWAY;
            parts.push(sockaddr(*ip, hop.index));
        }
        Gateway::Link => parts.push(sockaddr_link(hop.index)),
    }
    if dest.is_host() {
        flags |= RTF_HOST;
    } else {
        addrs |= RTA_NETMASK;
        parts.push(sockaddr(mask(dest.addr, dest.prefix), 0));
    }
    if dest.scoped {
        flags |= RTF_IFSCOPE;
    }
    parts.push(sockaddr_link(hop.index));

    let mut m = vec![0u8; HEADER];
    for mut p in parts {
        p.resize(padded(p.len()), 0);
        m.extend(p);
    }
    let len = m.len() as u16;
    m[0..2].copy_from_slice(&len.to_ne_bytes());
    m[2] = RTM_VERSION;
    m[3] = kind;
    m[4..6].copy_from_slice(&hop.index.to_ne_bytes());
    m[8..12].copy_from_slice(&flags.to_ne_bytes());
    m[12..16].copy_from_slice(&addrs.to_ne_bytes());
    m[20..24].copy_from_slice(&seq.to_ne_bytes());
    m
}

fn int(m: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([m[at], m[at + 1], m[at + 2], m[at + 3]])
}

/// Split a buffer into messages.
pub fn messages(mut buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let len = u16::from_ne_bytes([*buf.first()?, *buf.get(1)?]) as usize;
        if len < 4 || len > buf.len() {
            return None;
        }
        let (m, rest) = buf.split_at(len);
        buf = rest;
        Some(m)
    })
}

fn address(sa: &[u8]) -> Option<IpAddr> {
    match *sa.get(1)? {
        AF_INET => Some(IpAddr::from(<[u8; 4]>::try_from(sa.get(4..8)?).ok()?)),
        AF_INET6 => {
            let mut b = <[u8; 16]>::try_from(sa.get(8..24)?).ok()?;
            if b[0] == 0xfe && b[1] & 0xc0 == 0x80 {
                (b[2], b[3]) = (0, 0);
            }
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}

/// Read a route from a dump or a notification.
pub fn parse(m: &[u8]) -> Option<Route> {
    if m.len() < HEADER || m[2] != RTM_VERSION {
        return None;
    }
    let (flags, addrs) = (int(m, 8), int(m, 12));
    let mut rest = &m[HEADER..];
    let (mut dst, mut gateway, mut netmask) = (None, None, None);
    for bit in 0..8 {
        if addrs & (1 << bit) == 0 {
            continue;
        }
        let len = *rest.first()? as usize;
        let sa = rest.get(..len)?;
        match 1 << bit {
            RTA_DST => dst = Some(sa),
            RTA_GATEWAY => gateway = Some(sa),
            RTA_NETMASK => netmask = Some(sa),
            _ => {}
        }
        rest = rest.get(padded(len)..).unwrap_or_default();
    }
    let addr = address(dst?)?;
    let prefix = if flags & RTF_HOST != 0 {
        max_prefix(addr)
    } else {
        // Trailing zero bytes are cut off, and the family isn't filled in.
        let start = if addr.is_ipv4() { 4 } else { 8 };
        let bits = usize::from(max_prefix(addr)) / 8;
        netmask
            .unwrap_or_default()
            .iter()
            .skip(start)
            .take(bits)
            .map(|b| b.count_ones() as u8)
            .sum()
    };
    let gateway = match gateway.and_then(address) {
        Some(ip) if flags & RTF_GATEWAY != 0 => Gateway::Router(ip),
        _ => Gateway::Link,
    };
    Some(Route {
        dest: Dest {
            addr,
            prefix,
            scoped: flags & RTF_IFSCOPE != 0,
        },
        hop: Hop {
            gateway,
            index: u16::from_ne_bytes([m[4], m[5]]),
        },
        // Routes the kernel clones for single hosts inherit the marks, and go
        // with the route they came from.
        ours: flags & OURS == OURS && flags & RTF_WASCLONED == 0,
    })
}

/// A notification that means the network may have changed, and isn't about
/// our own routes or a neighbor being looked up.
pub fn is_network_change(m: &[u8]) -> bool {
    match m.get(3) {
        Some(&(RTM_NEWADDR | RTM_DELADDR | RTM_IFINFO)) => true,
        Some(&(RTM_ADD | RTM_DELETE | RTM_CHANGE)) if m.len() >= HEADER => {
            let flags = int(m, 8);
            flags & OURS != OURS && flags & (RTF_LLINFO | RTF_WASCLONED) == 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(s: &str) -> Dest {
        let (a, p) = s.split_once('/').unwrap();
        Dest::net(a.parse().unwrap(), p.parse().unwrap())
    }

    fn router(ip: &str, index: u16) -> Hop {
        Hop {
            gateway: Gateway::Router(ip.parse().unwrap()),
            index,
        }
    }

    #[test]
    fn requests_read_back() {
        let link = Hop {
            gateway: Gateway::Link,
            index: 21,
        };
        for (d, hop) in [
            (dest("5.0.0.0/8"), router("192.168.1.1", 11)),
            (dest("1.2.3.4/32"), router("192.168.1.1", 11)),
            (dest("185.143.232.0/22"), link.clone()),
            (dest("2a01::/16"), router("fe80::1", 11)),
            (
                Dest {
                    scoped: true,
                    ..dest("0.0.0.0/0")
                },
                link,
            ),
        ] {
            let m = request(RTM_ADD, 1, &d, &hop);
            assert_eq!(m.len() % 4, 0);
            let r = parse(&m).unwrap();
            assert_eq!((r.dest, r.hop, r.ours), (d, hop, true));
            assert!(!is_network_change(&m), "our own routes aren't news");
            let mut clone = m;
            let flags = int(&clone, 8) | RTF_WASCLONED;
            clone[8..12].copy_from_slice(&flags.to_ne_bytes());
            assert!(!parse(&clone).unwrap().ours);
        }
    }

    /// A net route as the kernel dumps it, with the netmask cut short.
    #[test]
    fn reads_short_netmasks() {
        let mut m = vec![0u8; HEADER];
        m.extend(sockaddr("128.0.0.0".parse().unwrap(), 0));
        m.extend(sockaddr("10.8.0.1".parse().unwrap(), 0));
        m.extend([5, 0, 0, 0, 0x80, 0, 0, 0]);
        let len = m.len() as u16;
        m[0..2].copy_from_slice(&len.to_ne_bytes());
        (m[2], m[3]) = (RTM_VERSION, 4);
        m[4..6].copy_from_slice(&21u16.to_ne_bytes());
        m[8..12].copy_from_slice(&(RTF_UP | RTF_GATEWAY).to_ne_bytes());
        m[12..16].copy_from_slice(&7i32.to_ne_bytes());
        let two = [m.clone(), m.clone()].concat();
        let all: Vec<Route> = messages(&two).filter_map(parse).collect();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].dest, dest("128.0.0.0/1"));
        assert_eq!(all[0].hop, router("10.8.0.1", 21));
        assert!(!all[0].ours);
        // The default route's netmask is empty.
        let at = HEADER + 32;
        m.truncate(at);
        m.extend([0, 0, 0, 0]);
        m[HEADER + 4] = 0;
        let len = m.len() as u16;
        m[0..2].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(parse(&m).unwrap().dest, dest("0.0.0.0/0"));
    }

    #[test]
    fn halves_beat_the_whole() {
        assert_eq!(
            dest("10.0.0.0/8").halves().unwrap(),
            [dest("10.0.0.0/9"), dest("10.128.0.0/9")]
        );
        assert_eq!(
            dest("2001:db8::/32").halves().unwrap()[1],
            dest("2001:db8:8000::/33")
        );
        assert!(Dest::host("1.1.1.1".parse().unwrap()).halves().is_none());
        assert!(dest("10.0.0.0/8").covers(&dest("10.1.0.0/16")));
        assert!(!dest("10.1.0.0/16").covers(&dest("10.0.0.0/8")));
        assert!(!dest("10.0.0.0/8").covers(&dest("::/0")));
    }

    #[test]
    fn survives_garbage() {
        assert_eq!(messages(&[1, 0]).count(), 0);
        assert_eq!(messages(&[200, 0, 5, 1, 0]).count(), 0);
        assert!(parse(&[0; 40]).is_none());
        let mut m = request(RTM_ADD, 1, &dest("5.0.0.0/8"), &router("10.0.0.1", 1));
        m.truncate(HEADER + 3);
        assert!(parse(&m).is_none());
    }
}
