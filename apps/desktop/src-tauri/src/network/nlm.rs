//! Which network we're on: Windows' own list of networks, by the names it
//! shows in the network menu.

use std::time::Duration;

use portal_core::names::{TAP_IFACE, TUNNEL_IFACE};
use tokio::sync::mpsc;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
    IF_TYPE_IEEE80211, MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NetworkListManager,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
};

use super::Network;

/// Adapters that lead to the internet, the preferred one first.
fn ways_out() -> Vec<u64> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let mut found: Vec<(u32, u64)> = Vec::new();
    // SAFETY: on success the table holds `NumEntries` rows until freed.
    unsafe {
        if GetIpForwardTable2(AF_INET, &mut table).is_err() {
            return Vec::new();
        }
        let t = &*table;
        let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
        for r in rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0)
        {
            let mut i = MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceLuid: r.InterfaceLuid,
                ..Default::default()
            };
            if GetIpInterfaceEntry(&mut i).is_ok() && i.Connected {
                found.push((r.Metric.saturating_add(i.Metric), r.InterfaceLuid.Value));
            }
        }
        FreeMibTable(table.cast());
    }
    found.sort();
    found.into_iter().map(|(_, luid)| luid).collect()
}

/// An adapter's name in Network Connections, and whether it's Wi-Fi.
fn adapter(luid: u64) -> Option<(String, bool)> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    // SAFETY: the LUID says which adapter to fill in.
    unsafe { GetIfEntry2(&mut row) }.ok().ok()?;
    let end = row.Alias.iter().position(|c| *c == 0)?;
    Some((
        String::from_utf16_lossy(&row.Alias[..end]),
        row.Type == IF_TYPE_IEEE80211,
    ))
}

/// What Windows calls the network that the adapter is on.
fn name_of(luid: u64) -> windows::core::Result<Option<String>> {
    // SAFETY: plain COM calls; the thread has joined an apartment.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let list: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
        let all = list.GetNetworkConnections()?;
        loop {
            let mut one: [Option<INetworkConnection>; 1] = [None];
            let mut n = 0;
            all.Next(&mut one, Some(&mut n))?;
            let Some(c) = one[0].take().filter(|_| n == 1) else {
                return Ok(None);
            };
            let mut at = NET_LUID_LH::default();
            if ConvertInterfaceGuidToLuid(&c.GetAdapterId()?, &mut at).is_ok() && at.Value == luid {
                return Ok(Some(c.GetNetwork()?.GetName()?.to_string()));
            }
        }
    }
}

fn primary() -> Option<Network> {
    let (luid, alias, wireless) = ways_out()
        .into_iter()
        .filter_map(|luid| adapter(luid).map(|(alias, wifi)| (luid, alias, wifi)))
        .find(|(_, alias, _)| alias != TUNNEL_IFACE && alias != TAP_IFACE)?;
    let name = name_of(luid).ok().flatten().unwrap_or(alias);
    Some(Network { name, wireless })
}

pub async fn current() -> Option<Network> {
    tauri::async_runtime::spawn_blocking(primary)
        .await
        .ok()
        .flatten()
}

unsafe extern "system" fn changed(
    tx: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: `notify` never frees it.
    let _ = unsafe { &*tx.cast::<mpsc::UnboundedSender<()>>() }.send(());
}

/// Tell `tx` about changes from now on. The app watches as long as it runs,
/// so there's nothing to take back.
fn notify(tx: mpsc::UnboundedSender<()>) {
    let tx: &'static _ = Box::leak(Box::new(tx));
    let mut handle = Default::default();
    // SAFETY: the context lives forever.
    let code = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(changed),
            Some(std::ptr::from_ref(tx).cast()),
            false,
            &mut handle,
        )
    };
    if code.is_err() {
        eprintln!("watching the network: {code:?}");
    }
}

/// Call `on_change` with the primary network now and whenever it changes.
pub async fn watch<F, Fut>(mut on_change: F)
where
    F: FnMut(Option<Network>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (tx, mut rx) = mpsc::unbounded_channel();
    notify(tx);
    let mut last = current().await;
    on_change(last.clone()).await;
    while rx.recv().await.is_some() {
        // Give the new connection a moment to settle (DHCP, DNS), and
        // Windows one to recognize the network.
        tokio::time::sleep(Duration::from_secs(3)).await;
        while rx.try_recv().is_ok() {}
        let now = current().await;
        if now != last {
            last = now.clone();
            on_change(now).await;
        }
    }
}
