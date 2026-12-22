//! Adapters, addresses, routes and connections, through the IP Helper API.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR, SOCKADDR_INET,
};

use super::{message, wide};

/// Metric of our routes: it tells them from everyone else's, also after a
/// crash.
pub const METRIC: u32 = 5470;

fn check(code: u32, what: &str) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    bail!("{what}: {}", message(code))
}

fn to_ip(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member is set.
    unsafe {
        match a.si_family {
            AF_INET => Some(Ipv4Addr::from(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr)).into()),
            AF_INET6 => Some(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn from_ip(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: a plain structure, filled in for its family.
    let mut a: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            a.Ipv4.sin_family = AF_INET;
            a.Ipv4.sin_addr.S_un.S_addr = u32::from(ip).to_be();
        }
        IpAddr::V6(ip) => {
            a.Ipv6.sin6_family = AF_INET6;
            a.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    a
}

/// The adapter called `alias` in Network Connections.
pub fn luid_of(alias: &str) -> Option<u64> {
    let name = wide(alias);
    // SAFETY: plain out parameter.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        (ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) == 0).then_some(luid.Value)
    }
}

pub fn index_of(luid: u64) -> Option<u32> {
    let luid = NET_LUID_LH { Value: luid };
    let mut index = 0;
    // SAFETY: plain out parameter.
    (unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } == 0).then_some(index)
}

/// The adapter's id in the registry, in braces.
pub fn guid_of(luid: u64) -> Option<String> {
    let luid = NET_LUID_LH { Value: luid };
    // SAFETY: plain out parameter.
    let g = unsafe {
        let mut guid: windows_sys::core::GUID = std::mem::zeroed();
        (ConvertInterfaceLuidToGuid(&luid, &mut guid) == 0).then_some(guid)?
    };
    let d = g.data4;
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    ))
}

pub fn is_up(luid: u64) -> bool {
    // SAFETY: a plain structure; the LUID says which adapter.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid.Value = luid;
        GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp
    }
}

/// Metric that routes through the adapter get on top of their own, while
/// it's connected.
fn interface_metric(luid: u64, v4: bool) -> Option<u32> {
    // SAFETY: a plain structure; the LUID and family say which one.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = if v4 { AF_INET } else { AF_INET6 };
        row.InterfaceLuid.Value = luid;
        (GetIpInterfaceEntry(&mut row) == 0 && row.Connected).then_some(row.Metric)
    }
}

/// Have the adapter's addresses work at once. By default Windows first asks
/// the network for three seconds whether someone else has them, which makes
/// no sense inside a tunnel. Windows forgets this when it restarts.
pub fn trust_addresses(luid: u64) -> Result<()> {
    for family in [AF_INET, AF_INET6] {
        // SAFETY: a plain structure, filled in by the calls.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut row);
            row.Family = family;
            row.InterfaceLuid.Value = luid;
            match GetIpInterfaceEntry(&mut row) {
                // The family is turned off there.
                ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => continue,
                code => check(code, "reading the adapter's settings")?,
            }
            if row.DadTransmits == 0 {
                continue;
            }
            row.DadTransmits = 0;
            // The call wants it so for IPv4, whatever was read.
            row.SitePrefixLength = 0;
            check(
                SetIpInterfaceEntry(&mut row),
                "changing the adapter's settings",
            )?;
        }
    }
    Ok(())
}

/// An address of this computer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    pub luid: u64,
    pub ip: IpAddr,
    pub prefix: u8,
}

pub fn addresses() -> Result<Vec<Address>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: on success the table holds `NumEntries` rows until freed.
    unsafe {
        check(
            GetUnicastIpAddressTable(AF_UNSPEC, &mut table),
            "listing addresses",
        )?;
        let t = &*table;
        let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
        let out = rows
            .iter()
            .filter_map(|r| {
                Some(Address {
                    luid: r.InterfaceLuid.Value,
                    ip: to_ip(&r.Address)?,
                    prefix: r.OnLinkPrefixLength,
                })
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(out)
    }
}

/// Take an address off its adapter, and the routes it brought with it.
pub fn delete_address(a: &Address) -> Result<()> {
    // SAFETY: a plain structure, filled in by the call; it outlives both.
    let code = unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid.Value = a.luid;
        row.Address = from_ip(a.ip);
        DeleteUnicastIpAddressEntry(&row)
    };
    match code {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code, "removing an address"),
    }
}

/// Where a route's packets go next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hop {
    pub luid: u64,
    /// The router, or zero for neighbors on the link itself.
    pub next: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Route {
    pub dest: (IpAddr, u8),
    pub hop: Hop,
    pub metric: u32,
    /// Added by a program or a person, not by the system.
    pub manual: bool,
    /// One of ours, by its metric.
    pub ours: bool,
}

pub fn routes() -> Result<Vec<Route>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: on success the table holds `NumEntries` rows until freed.
    unsafe {
        check(GetIpForwardTable2(AF_UNSPEC, &mut table), "listing routes")?;
        let t = &*table;
        let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
        let out = rows
            .iter()
            .filter_map(|r| {
                Some(Route {
                    dest: (
                        to_ip(&r.DestinationPrefix.Prefix)?,
                        r.DestinationPrefix.PrefixLength,
                    ),
                    hop: Hop {
                        luid: r.InterfaceLuid.Value,
                        next: to_ip(&r.NextHop)?,
                    },
                    metric: r.Metric,
                    manual: r.Protocol == MIB_IPPROTO_NETMGMT,
                    ours: r.Metric == METRIC && r.Protocol == MIB_IPPROTO_NETMGMT,
                })
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(out)
    }
}

/// The default routes of connected adapters other than `not`, best first.
pub fn default_routes(routes: &[Route], v4: bool, not: &[u64]) -> Vec<Hop> {
    let mut found: Vec<(u32, Hop)> = routes
        .iter()
        .filter(|r| r.dest.1 == 0 && r.dest.0.is_ipv4() == v4 && !r.ours)
        .filter(|r| !not.contains(&r.hop.luid))
        .filter_map(|r| {
            let base = interface_metric(r.hop.luid, v4)?;
            Some((base.saturating_add(r.metric), r.hop))
        })
        .collect();
    found.sort_by_key(|(metric, _)| *metric);
    found.into_iter().map(|(_, hop)| hop).collect()
}

fn row(dest: (IpAddr, u8), hop: Hop) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: a plain structure; the call fills in the defaults.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid.Value = hop.luid;
        row.DestinationPrefix.Prefix = from_ip(dest.0);
        row.DestinationPrefix.PrefixLength = dest.1;
        row.NextHop = from_ip(hop.next);
        row.Metric = METRIC;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Origin = NlroManual;
        row
    }
}

/// Add a route of ours; one that's already there is fine.
pub fn add_route(dest: (IpAddr, u8), hop: Hop) -> Result<()> {
    // SAFETY: the row outlives the call.
    match unsafe { CreateIpForwardEntry2(&row(dest, hop)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code, "adding a route"),
    }
}

/// Remove a route; one that's gone already, with its network, is fine.
pub fn delete_route(dest: (IpAddr, u8), hop: Hop) -> Result<()> {
    // SAFETY: the row outlives the call.
    match unsafe { DeleteIpForwardEntry2(&row(dest, hop)) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code, "removing a route"),
    }
}

/// Resolvers of the network adapter `luid`.
pub fn dns_servers(luid: u64) -> Result<Vec<IpAddr>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut len = 16 * 1024u32;
    for _ in 0..5 {
        // Eight-byte units keep the list aligned.
        let mut buf = vec![0u64; len.div_ceil(8) as usize];
        // SAFETY: the buffer is `len` bytes long.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(code, "listing adapters")?;
        let mut out = Vec::new();
        let mut at: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
        // SAFETY: a linked list inside `buf`.
        unsafe {
            while !at.is_null() {
                let a = &*at;
                let mut dns = if a.Luid.Value == luid {
                    a.FirstDnsServerAddress
                } else {
                    std::ptr::null_mut()
                };
                while !dns.is_null() {
                    out.extend(sockaddr((*dns).Address.lpSockaddr));
                    dns = (*dns).Next;
                }
                at = a.Next;
            }
        }
        // Placeholders of adapters without IPv6 DNS.
        out.retain(|ip| !matches!(ip, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfec0));
        return Ok(out);
    }
    bail!("the list of adapters keeps growing")
}

/// # Safety
/// `sa` is null or points at a socket address of its family.
unsafe fn sockaddr(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: as promised by the caller.
    unsafe {
        match (*sa).sa_family {
            AF_INET | AF_INET6 => to_ip(&*sa.cast::<SOCKADDR_INET>()),
            _ => None,
        }
    }
}

/// An open TCP connection.
#[derive(Debug, Clone)]
pub struct Tcp {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub pid: u32,
}

fn tcp_table(family: u16) -> Result<Vec<u32>> {
    let mut len = 32 * 1024u32;
    for _ in 0..5 {
        let mut buf = vec![0u32; len.div_ceil(4) as usize + 1024];
        len = buf.len() as u32 * 4;
        // SAFETY: the buffer is `len` bytes long.
        let code = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut len,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if code == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        check(code, "listing connections")?;
        return Ok(buf);
    }
    bail!("the list of connections keeps growing")
}

fn is_open(state: u32) -> bool {
    [MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT].contains(&(state as i32))
}

/// Open TCP connections.
pub fn connections() -> Result<Vec<Tcp>> {
    let port = |p: u32| u16::from_be(p as u16);
    let v4 = |a: u32| Ipv4Addr::from(u32::from_be(a));
    let mut out = Vec::new();
    // The tables start with their number of rows; both consist of 32-bit
    // units only.
    let table = tcp_table(AF_INET)?;
    // SAFETY: the system filled in that many rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),
            table[0] as usize,
        )
    };
    for r in rows.iter().filter(|r| is_open(r.dwState)) {
        out.push(Tcp {
            local: (v4(r.dwLocalAddr), port(r.dwLocalPort)).into(),
            peer: (v4(r.dwRemoteAddr), port(r.dwRemotePort)).into(),
            pid: r.dwOwningPid,
        });
    }
    let table = tcp_table(AF_INET6)?;
    // SAFETY: as above.
    let rows = unsafe {
        std::slice::from_raw_parts(
            table.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(),
            table[0] as usize,
        )
    };
    for r in rows.iter().filter(|r| is_open(r.dwState)) {
        out.push(Tcp {
            local: (Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort)).into(),
            peer: (Ipv6Addr::from(r.ucRemoteAddr), port(r.dwRemotePort)).into(),
            pid: r.dwOwningPid,
        });
    }
    Ok(out)
}

/// Close a connection; its app sees a reset. Windows only offers this for
/// IPv4.
pub fn close(local: (Ipv4Addr, u16), peer: (Ipv4Addr, u16)) -> Result<()> {
    // SAFETY: a plain structure of numbers.
    let mut row: MIB_TCPROW_LH = unsafe { std::mem::zeroed() };
    row.Anonymous.State = MIB_TCP_STATE_DELETE_TCB;
    row.dwLocalAddr = u32::from(local.0).to_be();
    row.dwLocalPort = u32::from(local.1.to_be());
    row.dwRemoteAddr = u32::from(peer.0).to_be();
    row.dwRemotePort = u32::from(peer.1.to_be());
    // SAFETY: the row outlives the call.
    check(unsafe { SetTcpEntry(&row) }, "closing a connection")
}

/// Calls back when routes, addresses or adapters change, until dropped.
pub struct Watch {
    handles: Vec<HANDLE>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

// SAFETY: the handles may be closed from any thread.
unsafe impl Send for Watch {}
// SAFETY: nothing is changed through a shared reference.
unsafe impl Sync for Watch {}

unsafe extern "system" fn on_route(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: `context` is the `Notify` that `Watch` keeps alive.
    unsafe { (*context.cast::<tokio::sync::Notify>()).notify_one() }
}

unsafe extern "system" fn on_interface(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: `context` is the `Notify` that `Watch` keeps alive.
    unsafe { (*context.cast::<tokio::sync::Notify>()).notify_one() }
}

impl Watch {
    pub fn new() -> Result<Watch> {
        let mut w = Watch {
            handles: Vec::new(),
            notify: std::sync::Arc::default(),
        };
        let context = std::sync::Arc::as_ptr(&w.notify).cast();
        let (mut routes, mut interfaces): (HANDLE, HANDLE) =
            (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: `context` stays alive until `drop` has cancelled both,
        // which waits for running callbacks.
        unsafe {
            check(
                NotifyRouteChange2(AF_UNSPEC, Some(on_route), context, false, &mut routes),
                "watching routes",
            )?;
            w.handles.push(routes);
            check(
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(on_interface),
                    context,
                    false,
                    &mut interfaces,
                ),
                "watching adapters",
            )?;
            w.handles.push(interfaces);
        }
        Ok(w)
    }

    pub async fn changed(&self) {
        self.notify.notified().await;
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for h in &self.handles {
            // SAFETY: each was registered once.
            unsafe { CancelMibChangeNotify2(*h) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real tables, without changing them.
    #[test]
    fn reads_the_tables() {
        let addrs = addresses().unwrap();
        assert!(addrs.iter().any(|a| a.ip.is_loopback()));
        let routes = routes().unwrap();
        let hop = default_routes(&routes, true, &[])[0];
        assert!(is_up(hop.luid) && index_of(hop.luid).is_some());
        assert!(addrs.iter().any(|a| a.luid == hop.luid));
        assert!(!dns_servers(hop.luid).unwrap().is_empty());
        assert!(luid_of("no such adapter").is_none());
    }

    #[test]
    fn closes_a_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut a = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _b = listener.accept().unwrap();
        let (local, peer) = (a.local_addr().unwrap(), a.peer_addr().unwrap());
        let found = connections()
            .unwrap()
            .into_iter()
            .find(|c| c.local == local && c.peer == peer)
            .expect("our own connection is listed");
        assert_eq!(found.pid, std::process::id());
        let v4 = |s: SocketAddr| match s {
            SocketAddr::V4(s) => (*s.ip(), s.port()),
            SocketAddr::V6(_) => unreachable!(),
        };
        // Needs administrator rights, which CI has.
        if close(v4(local), v4(peer)).is_ok() {
            use std::io::Read;
            assert!(a.read(&mut [0]).is_err());
        }
    }
}
