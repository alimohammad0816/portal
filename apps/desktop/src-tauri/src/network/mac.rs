//! Which network we're on, from the system's configuration store. macOS
//! treats Wi-Fi names as a hint to where you are, so it only tells them to
//! apps that may use the location; Portal asks for that when you want to
//! trust a network, not before.

use std::cell::RefCell;
use std::time::Duration;

use objc2::rc::Retained;
use objc2_core_location::{CLAuthorizationStatus, CLLocationManager};
use objc2_core_wlan::CWWiFiClient;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::{CFType, TCFType};
use system_configuration::core_foundation::dictionary::CFDictionary;
use system_configuration::core_foundation::propertylist::CFPropertyList;
use system_configuration::core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};
use tauri::AppHandle;
use tokio::sync::mpsc;

use super::Network;

const PRIMARY: &str = "State:/Network/Global/IPv4";

fn text(dict: &CFPropertyList, path: &[&str]) -> Option<String> {
    let mut dict = dict.downcast::<CFDictionary>()?;
    let (last, parents) = path.split_last()?;
    let get = |d: &CFDictionary, key: &str| -> Option<CFType> {
        let key = CFString::new(key);
        let v = d.find(key.as_CFTypeRef().cast())?;
        // SAFETY: values of a property list are CF objects, kept alive by
        // the retain that this does.
        Some(unsafe { CFType::wrap_under_get_rule((*v).cast()) })
    };
    for key in parents {
        dict = get(&dict, key)?.downcast::<CFDictionary>()?;
    }
    Some(get(&dict, last)?.downcast::<CFString>()?.to_string())
}

fn primary() -> Option<Network> {
    let store = SCDynamicStoreBuilder::new("Portal").build()?;
    let global = store.get(PRIMARY)?;
    let iface = text(&global, &["PrimaryInterface"])?;
    // Other VPNs; our own never becomes the primary connection.
    if iface.starts_with("utun") || iface.starts_with("ppp") || iface.starts_with("ipsec") {
        return None;
    }
    let service = store.get(
        format!(
            "Setup:/Network/Service/{}",
            text(&global, &["PrimaryService"])?
        )
        .as_str(),
    );
    let hardware = |k: &[&str]| service.as_ref().and_then(|s| text(s, k));
    let wireless = hardware(&["Interface", "Hardware"]).as_deref() == Some("AirPort")
        || wifi_iface().as_deref() == Some(iface.as_str());
    let name = if wireless {
        ssid().unwrap_or_default()
    } else {
        hardware(&["UserDefinedName"]).unwrap_or(iface)
    };
    Some(Network { name, wireless })
}

fn wifi_iface() -> Option<String> {
    // SAFETY: plain getters of a framework that may be used from any thread.
    unsafe {
        let iface = CWWiFiClient::sharedWiFiClient().interface()?;
        Some(iface.interfaceName()?.to_string())
    }
}

fn ssid() -> Option<String> {
    // SAFETY: as above.
    unsafe {
        let iface = CWWiFiClient::sharedWiFiClient().interface()?;
        Some(iface.ssid()?.to_string())
    }
}

pub async fn current() -> Option<Network> {
    tauri::async_runtime::spawn_blocking(primary)
        .await
        .ok()
        .flatten()
}

/// Tell `tx` about changes, for as long as someone listens.
fn notify(tx: mpsc::UnboundedSender<()>) -> Option<()> {
    type Info = mpsc::UnboundedSender<()>;
    fn changed(_: SCDynamicStore, _: CFArray<CFString>, tx: &mut Info) {
        if tx.send(()).is_err() {
            CFRunLoop::get_current().stop();
        }
    }
    let store = SCDynamicStoreBuilder::new("Portal watch")
        .callback_context(SCDynamicStoreCallBackContext {
            callout: changed,
            info: tx,
        })
        .build()?;
    let keys = CFArray::from_CFTypes(&[CFString::new(PRIMARY)]);
    // The name of the Wi-Fi network, which can change on its own.
    let patterns = CFArray::from_CFTypes(&[CFString::new("State:/Network/Interface/.*/AirPort")]);
    if !store.set_notification_keys(&keys, &patterns) {
        return None;
    }
    let source = store.create_run_loop_source()?;
    // SAFETY: the mode is a constant of the framework.
    CFRunLoop::get_current().add_source(&source, unsafe { kCFRunLoopCommonModes });
    CFRunLoop::run_current();
    Some(())
}

/// Call `on_change` with the primary network now and whenever it changes.
pub async fn watch<F, Fut>(mut on_change: F)
where
    F: FnMut(Option<Network>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (tx, mut rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || notify(tx));
    let mut last = current().await;
    on_change(last.clone()).await;
    while rx.recv().await.is_some() {
        // Give the new connection a moment to settle (DHCP, DNS).
        tokio::time::sleep(Duration::from_secs(2)).await;
        while rx.try_recv().is_ok() {}
        let now = current().await;
        if now != last {
            last = now.clone();
            on_change(now).await;
        }
    }
}

thread_local! {
    /// Lives on the main thread; macOS drops the question with it.
    static LOCATION: RefCell<Option<Retained<CLLocationManager>>> = const { RefCell::new(None) };
}

/// Ask to see Wi-Fi names, and wait for the user's answer. After a "no",
/// macOS doesn't ask again, so this opens the settings instead.
pub async fn allow_names(app: &AppHandle) -> Result<(), String> {
    for i in 0..120 {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let status = LOCATION.with_borrow_mut(|m| {
                // SAFETY: created and used on the main thread only.
                unsafe {
                    let m = m.get_or_insert_with(|| CLLocationManager::new());
                    if i == 0 {
                        m.requestWhenInUseAuthorization();
                    }
                    m.authorizationStatus()
                }
            });
            let _ = tx.send(status);
        })
        .map_err(|e| e.to_string())?;
        let status = rx.await.map_err(|e| e.to_string())?;
        if status == CLAuthorizationStatus::NotDetermined {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        if (status == CLAuthorizationStatus::Denied || status == CLAuthorizationStatus::Restricted)
            && i == 0
        {
            use tauri_plugin_opener::OpenerExt;
            let page =
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices";
            return app
                .opener()
                .open_url(page, None::<&str>)
                .map_err(|e| e.to_string());
        }
        break;
    }
    Ok(())
}
