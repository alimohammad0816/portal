//! macOS has no system bus, so clients talk to the daemon directly: the same
//! D-Bus interface, spoken over a Unix socket with one peer per connection.
//! The kernel says which user is on the other end.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::StreamExt;
use portal_core::names::OBJECT_PATH;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{debug, warn};
use zbus::object_server::SignalEmitter;

use crate::dbus::DaemonIface;
use crate::manager::Notice;

/// Clients at once; the app and a few terminals need far less.
const MAX_CLIENTS: usize = 64;
/// How long a client may take to introduce itself.
const HANDSHAKE: Duration = Duration::from_secs(5);

/// Listen on `path`, replacing a socket an earlier run left behind. Every
/// user may connect; `iface` decides by user id what they can do.
pub fn listen(path: &Path) -> Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

pub async fn serve(
    listener: UnixListener,
    notices: broadcast::Sender<Notice>,
    iface: impl Fn(u32) -> DaemonIface,
) {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                warn!("accepting a client: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (Ok(slot), Ok(peer)) = (slots.clone().try_acquire_owned(), stream.peer_cred()) else {
            debug!("refusing a client");
            continue;
        };
        let (iface, rx) = (iface(peer.uid()), notices.subscribe());
        tokio::spawn(async move {
            if let Err(e) = client(stream, iface, rx).await {
                debug!("client: {e:#}");
            }
            drop(slot);
        });
    }
}

/// Serve one client until it leaves.
async fn client(
    stream: UnixStream,
    iface: DaemonIface,
    mut notices: broadcast::Receiver<Notice>,
) -> Result<()> {
    let build = zbus::connection::Builder::unix_stream(stream)
        .server(zbus::Guid::generate())?
        .p2p()
        .serve_at(OBJECT_PATH, iface)?
        .build();
    let conn = tokio::time::timeout(HANDSHAKE, build).await??;
    let emitter = SignalEmitter::new(&conn, OBJECT_PATH)?;
    // Ends with the connection. The calls themselves are answered by zbus.
    let mut incoming = zbus::MessageStream::from(&conn);
    loop {
        tokio::select! {
            m = incoming.next() => match m {
                Some(Ok(_)) => {}
                _ => return Ok(()),
            },
            n = notices.recv() => match n {
                Ok(n) => n.emit(&emitter).await?,
                // A client that can't keep up misses some.
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use portal_core::{DaemonProxy, Status};
    use tokio::sync::mpsc;

    use super::*;
    use crate::backend::Mock;
    use crate::dbus::Auth;
    use crate::manager::{Manager, Platform};
    use crate::profiles::ProfileStore;

    #[tokio::test]
    async fn clients_call_and_hear_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let platform = Platform {
            system: false,
            settings_path: dir.path().join("settings.json"),
            geoip_dir: dir.path().join("geoip"),
            blocklist_dir: dir.path().join("blocklists"),
        };
        let store = ProfileStore::open(dir.path().join("profiles")).unwrap();
        let mgr = Manager::spawn(store, Arc::new(Mock), tx, platform);
        let (notices, _) = broadcast::channel(64);
        let all = notices.clone();
        tokio::spawn(async move {
            while let Some(n) = rx.recv().await {
                let _ = all.send(n);
            }
        });
        let path = dir.path().join("portald.sock");
        let listener = listen(&path).unwrap();
        let cache_dir = dir.path().to_path_buf();
        tokio::spawn(serve(listener, notices.clone(), move |uid| {
            // SAFETY: always succeeds.
            assert_eq!(uid, unsafe { libc::getuid() });
            DaemonIface {
                mgr: mgr.clone(),
                auth: Auth::Anyone,
                cache_dir: cache_dir.clone(),
            }
        }));

        let connect = || async {
            let s = UnixStream::connect(&path).await.unwrap();
            zbus::connection::Builder::unix_stream(s)
                .p2p()
                .build()
                .await
                .unwrap()
        };
        let (a, b) = (connect().await, connect().await);
        let (app, cli) = (
            DaemonProxy::new(&a).await.unwrap(),
            DaemonProxy::new(&b).await.unwrap(),
        );
        assert_eq!(app.version().await.unwrap(), env!("CARGO_PKG_VERSION"));
        let mut changes = app.receive_status_changed().await.unwrap();

        // One client acts, the other hears of it.
        let p = cli
            .import_profile("de.ovpn", "client\nremote de.example 1194\n")
            .await
            .unwrap();
        let p: portal_core::Profile = serde_json::from_str(&p).unwrap();
        cli.connect(&p.id, "{}").await.unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(5), changes.next())
            .await
            .unwrap()
            .unwrap();
        let s: Status = serde_json::from_str(heard.args().unwrap().status()).unwrap();
        assert_eq!(s.profile_id.as_deref(), Some(p.id.as_str()));

        // Open files travel along; this one isn't a signed package.
        let file = std::fs::File::open(dir.path().join("portald.sock").parent().unwrap()).unwrap();
        let err = cli.install_update((&file).into(), "").await.unwrap_err();
        assert!(err.to_string().contains("regular file"), "{err}");

        // A client that left doesn't hold up the others.
        drop((app, changes, a));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(notices.receiver_count(), 1);
        cli.disconnect().await.unwrap();
    }
}
