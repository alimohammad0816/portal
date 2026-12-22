//! Kill switch, IPv6 and DNS leak rules, and split tunneling's guard, as
//! filters of the Windows Filtering Platform. All of them belong to one
//! provider and sit in one sublayer, where the heaviest filter that matches
//! a connection decides. A change replaces them in one transaction, so there
//! is never a moment with half the rules. A connection that's refused fails
//! at once instead of timing out, and ones that are already open are checked
//! again after every change.
//!
//! The filters outlive the daemon: a crash leaves the kill switch closed.
//! Those of an always-on firewall also survive a restart of the computer.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use portal_core::SplitMode;

use super::{LAN_V4, LAN_V6, Plan};

/// Split tunneling's part of the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub mode: SplitMode,
    /// Only the daemon may look names up, so every lookup passes the DNS
    /// proxy: Windows can't redirect the others, only refuse them.
    pub capture_dns: bool,
    /// Listed networks.
    pub nets: BTreeSet<(IpAddr, u8)>,
    /// Looked-up addresses. They come and go one by one, so they're kept
    /// apart from the long lists.
    pub hosts: BTreeSet<IpAddr>,
    /// Programs that are split, by full path.
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
    /// Traffic of virtual machines and containers.
    ForwardV4,
    ForwardV6,
}

impl Layer {
    fn v4(self) -> bool {
        matches!(self, Self::ConnectV4 | Self::AcceptV4 | Self::ForwardV4)
    }

    fn forward(self) -> bool {
        matches!(self, Self::ForwardV4 | Self::ForwardV6)
    }
}

const CONNECT: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];
const SOCKETS: [Layer; 4] = [
    Layer::ConnectV4,
    Layer::ConnectV6,
    Layer::AcceptV4,
    Layer::AcceptV6,
];
const ALL: [Layer; 6] = [
    Layer::ConnectV4,
    Layer::ConnectV6,
    Layer::AcceptV4,
    Layer::AcceptV6,
    Layer::ForwardV4,
    Layer::ForwardV6,
];

/// What a filter looks at. Conditions of one kind are alternatives; those
/// of different kinds must all hold.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cond {
    Loopback,
    /// For the connection policies of `split::apps`.
    #[cfg_attr(not(windows), allow(dead_code))]
    NotLoopback,
    /// Leaves (or came in) through this adapter.
    Via(u64),
    /// One of the daemon's programs, or an app, by path.
    App(String),
    /// The kernel itself: drivers such as OpenVPN's.
    Kernel,
    Net(IpAddr, u8),
    Udp,
    Tcp,
    Icmp6,
    LocalPort(u16),
    RemotePort(u16),
    /// ICMP's type takes the place of the local port.
    IcmpType(u16),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rule {
    pub layer: Layer,
    pub weight: u8,
    pub permit: bool,
    pub conds: Vec<Cond>,
}

/// Addresses in one filter; more make several.
const CHUNK: usize = 1000;

/// What the rules need to know about this computer.
#[derive(Debug, Clone, Default)]
pub struct Host {
    /// The tunnel's adapters (their LUIDs).
    pub tunnels: Vec<u64>,
    /// The daemon and OpenVPN.
    pub own: Vec<String>,
    /// The program that Windows' own resolver runs in.
    pub resolver: Option<String>,
}

pub fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/').unwrap_or((s.trim(), ""));
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = if len.is_empty() {
        max
    } else {
        len.parse().ok()?
    };
    (len <= max).then_some((ip, len))
}

fn lan() -> Vec<(IpAddr, u8)> {
    LAN_V4
        .split(',')
        .chain(LAN_V6.split(','))
        .filter_map(parse_net)
        .collect()
}

struct Rules(Vec<Rule>);

impl Rules {
    fn add(&mut self, layers: &[Layer], weight: u8, permit: bool, conds: &[Cond]) {
        for layer in layers {
            self.0.push(Rule {
                layer: *layer,
                weight,
                permit,
                conds: conds.to_vec(),
            });
        }
    }

    /// The same for everything `split` lists.
    fn split(&mut self, weight: u8, permit: bool, conds: &[Cond], split: &Split) {
        let hosts = split
            .hosts
            .iter()
            .map(|ip| (*ip, if ip.is_ipv4() { 32 } else { 128 }));
        self.nets(&ALL, weight, permit, conds, split.nets.iter().copied());
        self.nets(&ALL, weight, permit, conds, hosts);
    }

    /// The same for any of `nets`, on the layers of their family.
    fn nets(
        &mut self,
        layers: &[Layer],
        weight: u8,
        permit: bool,
        conds: &[Cond],
        nets: impl IntoIterator<Item = (IpAddr, u8)>,
    ) {
        let (v4, v6): (Vec<_>, Vec<_>) = nets.into_iter().partition(|(ip, _)| ip.is_ipv4());
        for (list, is_v4) in [(v4, true), (v6, false)] {
            for chunk in list.chunks(CHUNK) {
                let mut all = conds.to_vec();
                all.extend(chunk.iter().map(|(ip, len)| Cond::Net(*ip, *len)));
                for layer in layers.iter().filter(|l| l.v4() == is_v4) {
                    self.add(&[*layer], weight, permit, &all);
                }
            }
        }
    }
}

/// The filters for a plan and split tunneling's rules, heaviest first.
pub fn ruleset(plan: &Plan, split: Option<&Split>, host: &Host) -> Vec<Rule> {
    if plan.is_empty() && split.is_none() {
        return Vec::new();
    }
    let mut r = Rules(Vec::new());
    let via: Vec<Cond> = host.tunnels.iter().map(|l| Cond::Via(*l)).collect();
    r.add(&SOCKETS, 15, true, &[Cond::Loopback]);
    // The daemon's own traffic: OpenVPN reaching the server, and the split
    // DNS proxy asking the physical network's resolvers.
    let own: Vec<Cond> = host.own.iter().map(|p| Cond::App(p.clone())).collect();
    if !own.is_empty() {
        r.add(&SOCKETS, 14, true, &own);
    }
    // With DCO the kernel sends the encrypted packets itself.
    let servers = plan.remotes.iter().copied().chain(plan.server);
    let servers: BTreeSet<(IpAddr, u8)> = servers
        .map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 }))
        .collect();
    r.nets(&SOCKETS, 14, true, &[Cond::Kernel], servers);

    let dns = |ports: &[u16]| -> Vec<Cond> {
        [Cond::Udp, Cond::Tcp]
            .into_iter()
            .chain(ports.iter().map(|p| Cond::RemotePort(*p)))
            .collect()
    };
    if let Some(s) = split {
        if s.capture_dns {
            // The system's resolver asks the DNS proxy, on this computer.
            r.add(&CONNECT, 13, false, &dns(&[53]));
        }
        if s.mode == SplitMode::Exclude && !via.is_empty() {
            // Split traffic has its own routes. When those are missing (no
            // network, no IPv6) it would enter the tunnel: refuse it.
            r.split(12, false, &via, s);
            for app in &s.apps {
                let mut c = via.clone();
                c.push(Cond::App(app.clone()));
                r.add(&CONNECT, 12, false, &c);
            }
        }
    }
    if !via.is_empty() {
        r.add(&ALL, 11, true, &via);
    }
    if plan.is_empty() {
        return finish(r);
    }

    if plan.connected && plan.dns_guard {
        // DNS (plain and DoT) may only leave through the tunnel.
        r.add(&CONNECT, 10, false, &dns(&[53, 853]));
    }
    if let Some(s) = split
        && plan.connected
    {
        match s.mode {
            // Split traffic is meant to go around the tunnel.
            SplitMode::Exclude => {
                r.split(9, true, &[], s);
                for app in &s.apps {
                    r.add(&SOCKETS, 9, true, &[Cond::App(app.clone())]);
                }
            }
            // Only split traffic uses the tunnel; the kill switch guards
            // just that.
            SplitMode::Include if plan.block => {
                r.split(9, false, &[], s);
                for app in &s.apps {
                    r.add(&CONNECT, 9, false, &[Cond::App(app.clone())]);
                }
                return finish(r);
            }
            SplitMode::Include => {}
        }
    }

    // Keeps the link itself working: DHCP, neighbor discovery and multicast
    // memberships.
    let v6: Vec<Layer> = ALL.into_iter().filter(|l| !l.v4()).collect();
    let nd = |r: &mut Rules| {
        let types = [133, 134, 135, 136, 143].map(Cond::IcmpType);
        let conds: Vec<Cond> = [Cond::Icmp6].into_iter().chain(types).collect();
        r.add(&[Layer::ConnectV6, Layer::AcceptV6], 8, true, &conds);
    };
    let lan_v6 = || lan().into_iter().filter(|(ip, _)| ip.is_ipv6());
    if plan.block {
        if !plan.connected
            && let Some(resolver) = &host.resolver
        {
            // To find the server.
            let mut c = dns(&[53]);
            c.push(Cond::App(resolver.clone()));
            r.add(&CONNECT, 8, true, &c);
        }
        let ports = |local, remote| [Cond::Udp, Cond::LocalPort(local), Cond::RemotePort(remote)];
        r.add(
            &[Layer::ConnectV4, Layer::AcceptV4],
            8,
            true,
            &ports(68, 67),
        );
        r.add(
            &[Layer::ConnectV6, Layer::AcceptV6],
            8,
            true,
            &ports(546, 547),
        );
        nd(&mut r);
        if plan.allow_lan {
            r.nets(&ALL, 7, true, &[], lan());
        }
        // Answers on their way back to a virtual machine.
        r.nets(&[Layer::ForwardV4, Layer::ForwardV6], 7, true, &[], lan());
        r.add(&ALL, 0, false, &[]);
    } else if plan.connected && plan.block_ipv6 && plan.split != Some(SplitMode::Include) {
        nd(&mut r);
        if plan.allow_lan {
            r.nets(&ALL, 7, true, &[], lan_v6());
        }
        r.add(&v6, 0, false, &[]);
    }
    finish(r)
}

/// Forwarded packets belong to no program and have no ports to look at.
fn finish(r: Rules) -> Vec<Rule> {
    let mut rules = r.0;
    rules.retain(|r| {
        !r.layer.forward()
            || r.conds
                .iter()
                .all(|c| matches!(c, Cond::Via(_) | Cond::Net(..)))
    });
    rules.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.cmp(b)));
    rules.dedup();
    rules
}

pub fn mask_v4(ip: Ipv4Addr, len: u8) -> (u32, u32) {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    (u32::from(ip) & mask, mask)
}

pub fn mask_v6(ip: Ipv6Addr, len: u8) -> [u8; 16] {
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    (u128::from(ip) & mask).to_be_bytes()
}

#[cfg(windows)]
pub use self::system::*;

#[cfg(windows)]
mod system {
    use std::sync::{Mutex, MutexGuard};

    use anyhow::{Context, Result, bail};
    use tracing::debug;
    use windows_sys::Win32::Foundation::{
        FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
        FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
    use windows_sys::core::GUID;

    use super::*;
    use crate::windows::wide;

    const PROVIDER: GUID = GUID::from_u128(0x5b7a2b1e_7d2c_4a51_9d57_70f7a1005470);
    const SUBLAYER: GUID = GUID::from_u128(0x5b7a2b1e_7d2c_4a51_9d57_70f7a1005471);

    /// A session with the filter engine.
    pub struct Engine(HANDLE);

    // SAFETY: the engine may be used from any thread; ours is behind a mutex.
    unsafe impl Send for Engine {}

    pub fn check(code: u32, what: &str) -> Result<()> {
        if code == 0 {
            return Ok(());
        }
        bail!("{what}: {}", crate::windows::message(code))
    }

    impl Engine {
        pub fn open() -> Result<Engine> {
            // SAFETY: a plain structure of numbers and null pointers.
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.txnWaitTimeoutInMSec = 10_000;
            let mut h: HANDLE = std::ptr::null_mut();
            // SAFETY: `session` and `h` outlive the call.
            let code = unsafe {
                FwpmEngineOpen0(
                    std::ptr::null(),
                    RPC_C_AUTHN_WINNT,
                    std::ptr::null(),
                    &session,
                    &mut h,
                )
            };
            check(code, "opening the filter engine")?;
            Ok(Engine(h))
        }

        pub fn raw(&self) -> HANDLE {
            self.0
        }

        /// Run `f` in a transaction: all of its changes happen, or none.
        pub fn transaction<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
            // SAFETY: the engine is open.
            check(
                unsafe { FwpmTransactionBegin0(self.0, 0) },
                "starting a transaction",
            )?;
            match f() {
                Ok(v) => {
                    // SAFETY: as above.
                    let code = unsafe { FwpmTransactionCommit0(self.0) };
                    check(code, "changing the firewall")?;
                    Ok(v)
                }
                Err(e) => {
                    // SAFETY: as above.
                    unsafe { FwpmTransactionAbort0(self.0) };
                    Err(e)
                }
            }
        }

        fn register(&self) -> Result<()> {
            let mut name = wide("Portal");
            // SAFETY: plain structures; the pointers set below stay valid
            // for the calls.
            let mut p: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
            p.providerKey = PROVIDER;
            p.displayData.name = name.as_mut_ptr();
            p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            let mut key = PROVIDER;
            let mut s: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            s.subLayerKey = SUBLAYER;
            s.displayData.name = name.as_mut_ptr();
            s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            s.providerKey = &mut key;
            s.weight = u16::MAX;
            for code in unsafe {
                [
                    FwpmProviderAdd0(self.0, &p, std::ptr::null_mut()),
                    FwpmSubLayerAdd0(self.0, &s, std::ptr::null_mut()),
                ]
            } {
                if code != FWP_E_ALREADY_EXISTS as u32 {
                    check(code, "registering with the firewall")?;
                }
            }
            Ok(())
        }

        /// Ids of our filters.
        pub fn filters(&self) -> Result<Vec<u64>> {
            // Templates want a layer, so this walks through all filters.
            let mut ids = Vec::new();
            let mut walk: HANDLE = std::ptr::null_mut();
            // SAFETY: entries are valid until freed; each is checked for a
            // provider before that's read.
            unsafe {
                check(
                    FwpmFilterCreateEnumHandle0(self.0, std::ptr::null(), &mut walk),
                    "listing filters",
                )?;
                loop {
                    let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                    let mut n = 0u32;
                    let code = FwpmFilterEnum0(self.0, walk, 512, &mut entries, &mut n);
                    if code != 0 {
                        FwpmFilterDestroyEnumHandle0(self.0, walk);
                        check(code, "listing filters")?;
                    }
                    for i in 0..n as usize {
                        let f = &**entries.add(i);
                        if !f.providerKey.is_null() && same(&*f.providerKey, &PROVIDER) {
                            ids.push(f.filterId);
                        }
                    }
                    FwpmFreeMemory0((&raw mut entries).cast());
                    if n < 512 {
                        break;
                    }
                }
                FwpmFilterDestroyEnumHandle0(self.0, walk);
            }
            Ok(ids)
        }

        fn delete(&self, id: u64) -> Result<()> {
            // SAFETY: the engine is open.
            let code = unsafe { FwpmFilterDeleteById0(self.0, id) };
            if code == FWP_E_FILTER_NOT_FOUND as u32 {
                return Ok(());
            }
            check(code, "removing a filter")
        }

        /// Add one filter; its id.
        fn add(&self, rule: &Rule, persistent: bool) -> Result<u64> {
            let mut held = Held::default();
            let mut conds = Vec::with_capacity(rule.conds.len());
            for c in &rule.conds {
                conds.push(held.condition(c)?);
            }
            let mut name = wide("Portal");
            let mut key = PROVIDER;
            // SAFETY: a plain structure; the pointers set below stay valid
            // for the call.
            let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
            f.displayData.name = name.as_mut_ptr();
            f.providerKey = &mut key;
            f.layerKey = match rule.layer {
                Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                Layer::ForwardV4 => FWPM_LAYER_IPFORWARD_V4,
                Layer::ForwardV6 => FWPM_LAYER_IPFORWARD_V6,
            };
            if rule.layer.forward() {
                // There, the adapter a packet leaves through is another field.
                for c in conds
                    .iter_mut()
                    .filter(|c| same(&c.fieldKey, &FWPM_CONDITION_IP_LOCAL_INTERFACE))
                {
                    c.fieldKey = FWPM_CONDITION_IP_FORWARD_INTERFACE;
                }
                for c in conds
                    .iter_mut()
                    .filter(|c| same(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS))
                {
                    c.fieldKey = FWPM_CONDITION_IP_DESTINATION_ADDRESS;
                }
            }
            f.subLayerKey = SUBLAYER;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = rule.weight;
            f.numFilterConditions = conds.len() as u32;
            f.filterCondition = conds.as_mut_ptr();
            f.action.r#type = if rule.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            };
            if persistent {
                f.flags = FWPM_FILTER_FLAG_PERSISTENT;
            }
            let mut id = 0u64;
            // SAFETY: everything `f` points to is alive.
            let code = unsafe { FwpmFilterAdd0(self.0, &f, std::ptr::null_mut(), &mut id) };
            check(code, "adding a filter")?;
            Ok(id)
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            // SAFETY: open until here.
            unsafe { FwpmEngineClose0(self.0) };
        }
    }

    pub fn same(a: &GUID, b: &GUID) -> bool {
        (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
    }

    /// Keeps what conditions point to in one place in memory.
    #[derive(Default)]
    #[allow(clippy::vec_box)] // They must stay put while the lists grow.
    pub struct Held {
        v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
        v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
        numbers: Vec<Box<u64>>,
        blobs: Vec<(Vec<u8>, Box<FWP_BYTE_BLOB>)>,
    }

    impl Held {
        fn blob(&mut self, mut bytes: Vec<u8>) -> *mut FWP_BYTE_BLOB {
            let blob = Box::new(FWP_BYTE_BLOB {
                size: bytes.len() as u32,
                data: bytes.as_mut_ptr(),
            });
            self.blobs.push((bytes, blob));
            let (_, blob) = self.blobs.last_mut().expect("just added");
            &mut **blob
        }

        fn number(&mut self, n: u64) -> *mut u64 {
            self.numbers.push(Box::new(n));
            &mut **self.numbers.last_mut().expect("just added")
        }

        pub fn condition(&mut self, c: &Cond) -> Result<FWPM_FILTER_CONDITION0> {
            // SAFETY: a plain structure, filled in below.
            let mut out: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            out.matchType = FWP_MATCH_EQUAL;
            let v = &mut out.conditionValue;
            let protocol = |v: &mut FWP_CONDITION_VALUE0, p: i32| {
                v.r#type = FWP_UINT8;
                v.Anonymous.uint8 = p as u8;
            };
            let port = |v: &mut FWP_CONDITION_VALUE0, p: u16| {
                v.r#type = FWP_UINT16;
                v.Anonymous.uint16 = p;
            };
            out.fieldKey = match c {
                Cond::Loopback | Cond::NotLoopback => {
                    out.matchType = if *c == Cond::Loopback {
                        FWP_MATCH_FLAGS_ALL_SET
                    } else {
                        FWP_MATCH_FLAGS_NONE_SET
                    };
                    v.r#type = FWP_UINT32;
                    v.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                    FWPM_CONDITION_FLAGS
                }
                Cond::Via(luid) => {
                    v.r#type = FWP_UINT64;
                    v.Anonymous.uint64 = self.number(*luid);
                    FWPM_CONDITION_IP_LOCAL_INTERFACE
                }
                Cond::App(path) => {
                    v.r#type = FWP_BYTE_BLOB_TYPE;
                    v.Anonymous.byteBlob = self.blob(app_id(path)?);
                    FWPM_CONDITION_ALE_APP_ID
                }
                Cond::Kernel => {
                    let id = wide("System")
                        .iter()
                        .flat_map(|c| c.to_le_bytes())
                        .collect();
                    v.r#type = FWP_BYTE_BLOB_TYPE;
                    v.Anonymous.byteBlob = self.blob(id);
                    FWPM_CONDITION_ALE_APP_ID
                }
                Cond::Net(IpAddr::V4(ip), len) => {
                    let (addr, mask) = mask_v4(*ip, *len);
                    self.v4.push(Box::new(FWP_V4_ADDR_AND_MASK { addr, mask }));
                    v.r#type = FWP_V4_ADDR_MASK;
                    v.Anonymous.v4AddrMask = &mut **self.v4.last_mut().expect("just added");
                    FWPM_CONDITION_IP_REMOTE_ADDRESS
                }
                Cond::Net(IpAddr::V6(ip), len) => {
                    self.v6.push(Box::new(FWP_V6_ADDR_AND_MASK {
                        addr: mask_v6(*ip, *len),
                        prefixLength: *len,
                    }));
                    v.r#type = FWP_V6_ADDR_MASK;
                    v.Anonymous.v6AddrMask = &mut **self.v6.last_mut().expect("just added");
                    FWPM_CONDITION_IP_REMOTE_ADDRESS
                }
                Cond::Udp => {
                    protocol(v, IPPROTO_UDP);
                    FWPM_CONDITION_IP_PROTOCOL
                }
                Cond::Tcp => {
                    protocol(v, IPPROTO_TCP);
                    FWPM_CONDITION_IP_PROTOCOL
                }
                Cond::Icmp6 => {
                    protocol(v, IPPROTO_ICMPV6);
                    FWPM_CONDITION_IP_PROTOCOL
                }
                Cond::LocalPort(p) | Cond::IcmpType(p) => {
                    port(v, *p);
                    FWPM_CONDITION_IP_LOCAL_PORT
                }
                Cond::RemotePort(p) => {
                    port(v, *p);
                    FWPM_CONDITION_IP_REMOTE_PORT
                }
            };
            Ok(out)
        }
    }

    /// How the filter engine names a program.
    fn app_id(path: &str) -> Result<Vec<u8>> {
        let name = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: on success the blob is valid until freed.
        unsafe {
            let code = FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob);
            check(code, path)?;
            let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
            FwpmFreeMemory0((&raw mut blob).cast());
            Ok(id)
        }
    }

    struct State {
        engine: Engine,
        plan: Plan,
        split: Option<Split>,
        /// What's loaded, with each filter's id.
        loaded: Vec<(Rule, bool, u64)>,
        /// The first load also removes what an earlier run left.
        fresh: bool,
    }

    static STATE: Mutex<Option<State>> = Mutex::new(None);

    fn state() -> Result<MutexGuard<'static, Option<State>>> {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.is_none() {
            let engine = Engine::open()?;
            engine.register()?;
            *st = Some(State {
                engine,
                plan: Plan::default(),
                split: None,
                loaded: Vec::new(),
                fresh: true,
            });
        }
        Ok(st)
    }

    fn host() -> Host {
        let own = std::env::current_exe().ok();
        let dir = own.as_deref().and_then(|p| p.parent());
        let openvpn = dir.map(|d| d.join("openvpn").join("openvpn.exe"));
        Host {
            tunnels: crate::split::net::windows::tunnel_luids(),
            own: [own.clone(), openvpn]
                .into_iter()
                .flatten()
                .filter(|p| p.exists())
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            resolver: Some(
                crate::windows::system_dir()
                    .join("svchost.exe")
                    .to_string_lossy()
                    .into_owned(),
            ),
        }
    }

    fn enforce(st: &mut State, plan: Plan, split: Option<Split>) -> Result<()> {
        let mut split = split;
        if let Some(s) = &mut split {
            // A program that isn't there has no traffic, and no id either.
            s.apps.retain(|a| std::path::Path::new(a).is_file());
        }
        let want = ruleset(&plan, split.as_ref(), &host());
        let keep = plan.persistent && plan.block;
        let old = if st.fresh {
            st.engine.filters()?
        } else {
            Vec::new()
        };
        let engine = &st.engine;
        let loaded = &st.loaded;
        let next = engine.transaction(|| {
            for id in &old {
                engine.delete(*id)?;
            }
            let mut have: std::collections::BTreeMap<&Rule, (bool, u64)> =
                loaded.iter().map(|(r, k, id)| (r, (*k, *id))).collect();
            let mut next = Vec::with_capacity(want.len());
            for rule in want {
                let id = match have.get(&rule).copied() {
                    Some((k, id)) if k == keep => {
                        have.remove(&rule);
                        id
                    }
                    _ => engine.add(&rule, keep)?,
                };
                next.push((rule, keep, id));
            }
            for (_, id) in have.into_values() {
                engine.delete(id)?;
            }
            Ok(next)
        })?;
        debug!("firewall: {} filter(s)", next.len());
        st.loaded = next;
        st.fresh = false;
        (st.plan, st.split) = (plan, split);
        Ok(())
    }

    /// Replace the kill switch's part of the rules.
    pub fn load(plan: &Plan) -> Result<()> {
        let mut guard = state()?;
        let st = guard.as_mut().context("no filter engine")?;
        let split = st.split.clone();
        enforce(st, plan.clone(), split)
    }

    /// Replace split tunneling's part of the rules.
    pub fn load_split(split: Option<Split>) -> Result<()> {
        let mut guard = state()?;
        let st = guard.as_mut().context("no filter engine")?;
        let plan = st.plan.clone();
        enforce(st, plan, split)
    }

    /// Change which programs are split.
    pub fn set_apps(apps: Vec<String>) -> Result<()> {
        let mut guard = state()?;
        let st = guard.as_mut().context("no filter engine")?;
        let Some(mut split) = st.split.clone() else {
            return Ok(());
        };
        split.apps = apps;
        let plan = st.plan.clone();
        enforce(st, plan, Some(split))
    }

    /// Take everything of ours out of the filter engine (when uninstalling).
    pub fn remove_all() -> Result<()> {
        let engine = Engine::open()?;
        let ids = engine.filters()?;
        engine.transaction(|| {
            for id in &ids {
                engine.delete(*id)?;
            }
            // SAFETY: the engine is open and the keys live long enough.
            let (sublayer, provider) = unsafe {
                (
                    FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER),
                    FwpmProviderDeleteByKey0(engine.0, &PROVIDER),
                )
            };
            if sublayer != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                check(sublayer, "removing the firewall's sublayer")?;
            }
            if provider != FWP_E_PROVIDER_NOT_FOUND as u32 {
                check(provider, "removing the firewall's provider")?;
            }
            Ok(())
        })
    }

    /// Programs are told apart by path here.
    pub fn own_cgroup() -> Option<String> {
        None
    }

    pub fn resolver_cgroup() -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUN: u64 = 7;

    fn host() -> Host {
        Host {
            tunnels: vec![TUN],
            own: vec!["portald.exe".into(), "openvpn.exe".into()],
            resolver: Some("svchost.exe".into()),
        }
    }

    /// A connection to judge.
    struct Conn {
        ip: IpAddr,
        port: u16,
        via: u64,
        app: &'static str,
    }

    fn conn(ip: &str, port: u16, via: u64) -> Conn {
        Conn {
            ip: ip.parse().unwrap(),
            port,
            via,
            app: "browser.exe",
        }
    }

    /// Judge a TCP connection the way the filter engine does.
    fn allows(rules: &[Rule], c: &Conn) -> bool {
        let layer = if c.ip.is_ipv4() {
            Layer::ConnectV4
        } else {
            Layer::ConnectV6
        };
        let holds = |cond: &Cond| match cond {
            Cond::Loopback => c.ip.is_loopback(),
            Cond::NotLoopback => !c.ip.is_loopback(),
            Cond::Via(l) => *l == c.via,
            Cond::App(a) => a == c.app,
            Cond::Kernel => c.app == "System",
            Cond::Net(IpAddr::V4(n), len) => match c.ip {
                IpAddr::V4(ip) => mask_v4(*n, *len) == mask_v4(ip, *len),
                IpAddr::V6(_) => false,
            },
            Cond::Net(IpAddr::V6(n), len) => match c.ip {
                IpAddr::V6(ip) => mask_v6(*n, *len) == mask_v6(ip, *len),
                IpAddr::V4(_) => false,
            },
            Cond::Tcp => true,
            Cond::RemotePort(p) => *p == c.port,
            Cond::Udp | Cond::Icmp6 | Cond::LocalPort(_) | Cond::IcmpType(_) => false,
        };
        let kind = |cond: &Cond| match cond {
            Cond::Loopback | Cond::NotLoopback => 0,
            Cond::Via(_) => 1,
            Cond::App(_) | Cond::Kernel => 2,
            Cond::Net(..) => 3,
            Cond::Udp | Cond::Tcp | Cond::Icmp6 => 4,
            Cond::LocalPort(_) | Cond::IcmpType(_) => 5,
            Cond::RemotePort(_) => 6,
        };
        rules
            .iter()
            .filter(|r| r.layer == layer)
            .find(|r| {
                (0..7).all(|k| {
                    let mut of = r.conds.iter().filter(|c| kind(c) == k).peekable();
                    of.peek().is_none() || of.any(holds)
                })
            })
            .is_none_or(|r| r.permit)
    }

    fn base() -> Plan {
        Plan {
            block: true,
            connected: true,
            allow_lan: true,
            block_ipv6: true,
            dns_guard: true,
            ..Plan::default()
        }
    }

    fn split(mode: SplitMode, nets: &[&str]) -> Split {
        Split {
            mode,
            capture_dns: mode == SplitMode::Exclude,
            nets: nets.iter().filter_map(|n| parse_net(n)).collect(),
            hosts: BTreeSet::from(["7.7.7.7".parse().unwrap()]),
            apps: vec!["game.exe".into()],
        }
    }

    #[test]
    fn nothing_to_do_means_no_filters() {
        assert!(ruleset(&Plan::default(), None, &host()).is_empty());
    }

    #[test]
    fn kill_switch() {
        let r = ruleset(&base(), None, &host());
        assert!(allows(&r, &conn("1.1.1.1", 443, TUN)));
        assert!(!allows(&r, &conn("1.1.1.1", 443, 1)));
        assert!(allows(&r, &conn("192.168.1.9", 443, 1)));
        assert!(allows(&r, &conn("127.0.0.1", 53, 1)));
        assert!(
            !allows(&r, &conn("192.168.1.1", 53, 1)),
            "the router's DNS would leak names"
        );
        assert!(!allows(&r, &conn("2606:4700::1111", 443, 1)));
        let own = Conn {
            app: "openvpn.exe",
            ..conn("5.6.7.8", 1194, 1)
        };
        assert!(allows(&r, &own));
        let strict = Plan {
            allow_lan: false,
            ..base()
        };
        let r = ruleset(&strict, None, &host());
        assert!(!allows(&r, &conn("192.168.1.9", 443, 1)));
    }

    #[test]
    fn only_the_server_is_open_to_the_kernel() {
        let plan = Plan {
            connected: false,
            remotes: vec!["5.6.7.8".parse().unwrap()],
            ..base()
        };
        let r = ruleset(&plan, None, &host());
        let kernel = |ip| Conn {
            app: "System",
            ..conn(ip, 1194, 1)
        };
        assert!(allows(&r, &kernel("5.6.7.8")));
        assert!(!allows(&r, &kernel("5.6.7.9")));
        assert!(!allows(&r, &conn("5.6.7.8", 1194, 1)), "not for others");
        let resolver = |port| Conn {
            app: "svchost.exe",
            ..conn("8.8.8.8", port, 1)
        };
        assert!(allows(&r, &resolver(53)), "to find the server");
        assert!(!allows(&r, &resolver(443)));
    }

    #[test]
    fn excluded_sites_never_enter_the_tunnel() {
        for plan in [base(), Plan::default()] {
            let s = split(SplitMode::Exclude, &["9.9.9.0/24", "2a01::/16"]);
            let r = ruleset(&plan, Some(&s), &host());
            assert!(allows(&r, &conn("9.9.9.9", 443, 1)));
            assert!(!allows(&r, &conn("9.9.9.9", 443, TUN)));
            assert!(!allows(&r, &conn("7.7.7.7", 443, TUN)));
            assert!(allows(&r, &conn("7.7.7.7", 443, 1)));
            assert!(!allows(&r, &conn("2a01::1", 443, TUN)));
            assert!(allows(&r, &conn("2a01::1", 443, 1)));
            assert!(allows(&r, &conn("1.1.1.1", 443, TUN)));
            // Whichever server a program asks, only the proxy's answers count.
            assert!(!allows(&r, &conn("8.8.8.8", 53, TUN)));
            let game = |via| Conn {
                app: "game.exe",
                ..conn("1.1.1.1", 443, via)
            };
            assert!(allows(&r, &game(1)));
            assert!(!allows(&r, &game(TUN)));
        }
    }

    #[test]
    fn listed_sites_only_use_the_tunnel() {
        let s = split(SplitMode::Include, &["9.9.9.9"]);
        let plan = Plan {
            split: Some(SplitMode::Include),
            dns_guard: false,
            ..base()
        };
        let r = ruleset(&plan, Some(&s), &host());
        assert!(allows(&r, &conn("9.9.9.9", 443, TUN)));
        assert!(!allows(&r, &conn("9.9.9.9", 443, 1)));
        assert!(allows(&r, &conn("1.1.1.1", 443, 1)));
    }

    #[test]
    fn long_lists_make_several_filters() {
        let nets: Vec<String> = (0..2500u32)
            .map(|i| Ipv4Addr::from(i << 8).to_string())
            .collect();
        let nets: Vec<&str> = nets.iter().map(String::as_str).collect();
        let s = split(SplitMode::Exclude, &nets);
        let r = ruleset(&Plan::default(), Some(&s), &host());
        let blocks = r
            .iter()
            .filter(|r| r.layer == Layer::ConnectV4 && !r.permit && r.weight == 12)
            .filter(|r| r.conds.iter().any(|c| matches!(c, Cond::Net(..))));
        // The last one is for looked-up addresses.
        assert_eq!(blocks.count(), 4);
    }
}
